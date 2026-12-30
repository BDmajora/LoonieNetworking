/*
 * PROJECT:     LiberNT TCP/IP driver
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     TCP loss detection (RFC 2018, 8985), rate reduction (RFC 9937), CUBIC (RFC 9438) and timeouts (RFC 6298)
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "lwip/opt.h"

#if LWIP_TCP

#include <string.h>
#include "lwip/priv/tcp_priv.h"
#include "lwip/def.h"

#define SEQ_OF(seg) lwip_ntohl((seg)->tcphdr->seqno)
#define END_OF(seg) (SEQ_OF(seg) + TCP_TCPLEN(seg))

#define REC_MAX_RTO_US      60000000U
#define REC_MIN_RTT_WINDOW  10000000U
#define REC_DUPACKS         3

/* Backoff of the retransmission timer as Windows 11 runs it, the last entry before the connection is given up */
static const u8_t rec_backoff[8] = { 0, 1, 2, 2, 2, 3, 4, 5 };

struct rec_block {
  u32_t left;
  u32_t right;
};

static struct {
  struct rec_block blocks[4];
  u8_t count;
  u8_t dsack;
  u32_t acked;
  u32_t delivered;
  u32_t pipe;
  u32_t rtt;
  u32_t now;
  u8_t rtt_valid;
} ack;

static void
rec_check(const struct tcp_pcb *pcb)
{
  LWIP_ASSERT("nothing is in flight without a segment", pcb->unacked != NULL || pcb->rec.outstanding == 0);
  LWIP_ASSERT("a segment in flight is counted", pcb->unacked == NULL || pcb->rec.outstanding != 0);
  LWIP_ASSERT("marked data is in flight", pcb->rec.sacked + pcb->rec.lost <= pcb->rec.outstanding);
  LWIP_ASSERT("retransmitted data is in flight", pcb->rec.rexmitted <= pcb->rec.outstanding);
  LWIP_ASSERT("a lost segment is counted", pcb->rec.lost_pending == 0 || pcb->rec.lost != 0);
  LWIP_UNUSED_ARG(pcb);
}

static int
rec_sent_after(u32_t time1, u32_t end1, u32_t time2, u32_t end2)
{
  return (s32_t)(time1 - time2) > 0 || (time1 == time2 && TCP_SEQ_GT(end1, end2));
}

u32_t
tcp_rec_pipe(const struct tcp_pcb *pcb)
{
  u32_t gone = pcb->rec.sacked + pcb->rec.lost + pcb->rec.dup_bytes;
  u32_t sent = pcb->rec.outstanding + pcb->rec.rexmitted;

  return sent > gone ? sent - gone : 0;
}

static void
rec_forget(struct tcp_pcb *pcb, struct tcp_seg *seg)
{
  u32_t len = TCP_TCPLEN(seg);

  if (seg->state & TCP_SEG_SACKED) {
    LWIP_ASSERT("a received segment is not lost", (seg->state & (TCP_SEG_LOST | TCP_SEG_REXMITTED)) == 0);
    LWIP_ASSERT("sacked bytes", pcb->rec.sacked >= len);
    LWIP_ASSERT("sacked segments", pcb->rec.sacked_segs > 0);
    pcb->rec.sacked -= len;
    pcb->rec.sacked_segs--;
  }
  if (seg->state & TCP_SEG_LOST) {
    LWIP_ASSERT("lost bytes", pcb->rec.lost >= len);
    pcb->rec.lost -= len;
    if (!(seg->state & TCP_SEG_REXMITTED)) {
      LWIP_ASSERT("lost segments", pcb->rec.lost_pending > 0);
      pcb->rec.lost_pending--;
    }
  }
  if (seg->state & TCP_SEG_REXMITTED) {
    LWIP_ASSERT("retransmitted bytes", pcb->rec.rexmitted >= len);
    pcb->rec.rexmitted -= len;
  }
  seg->state = 0;
}

static void
rec_mark_lost(struct tcp_pcb *pcb, struct tcp_seg *seg)
{
  u32_t len = TCP_TCPLEN(seg);

  LWIP_ASSERT("a received segment is not lost", (seg->state & TCP_SEG_SACKED) == 0);
  LWIP_ASSERT("the segment is not already waiting", (seg->state & (TCP_SEG_LOST | TCP_SEG_REXMITTED)) != TCP_SEG_LOST);
  if (seg->state & TCP_SEG_REXMITTED) {
    LWIP_ASSERT("retransmitted bytes", pcb->rec.rexmitted >= len);
    pcb->rec.rexmitted -= len;
    seg->state &= (u8_t)~TCP_SEG_REXMITTED;
  }
  if (!(seg->state & TCP_SEG_LOST)) {
    pcb->rec.lost += len;
    seg->state |= TCP_SEG_LOST;
  }
  pcb->rec.lost_pending++;
}

/* The path delivered this segment: take its time (RFC 8985, 6.2 step 2) and see whether it was overtaken (step 3) */
static void
rec_delivered(struct tcp_pcb *pcb, struct tcp_seg *seg, u32_t now)
{
  u32_t rtt = now - seg->xmit_time, end = END_OF(seg);

  ack.delivered += TCP_TCPLEN(seg);
  if (seg->rexmits == 0) {
    if (!ack.rtt_valid) {
      ack.rtt = rtt;
      ack.rtt_valid = 1;
    }
    if (!pcb->rec.min_rtt_valid || rtt <= pcb->rec.min_rtt || now - pcb->rec.min_rtt_time > REC_MIN_RTT_WINDOW) {
      pcb->rec.min_rtt = rtt;
      pcb->rec.min_rtt_time = now;
      pcb->rec.min_rtt_valid = 1;
    }
    if (!pcb->rec.fack_valid || TCP_SEQ_GT(end, pcb->rec.fack)) {
      pcb->rec.fack = end;
      pcb->rec.fack_valid = 1;
    } else if (TCP_SEQ_LT(end, pcb->rec.fack)) {
      pcb->rec.reordering = 1;
    }
  } else if (pcb->rec.min_rtt_valid && rtt < pcb->rec.min_rtt) {
    return;
  }
  if (!pcb->rec.newest_valid || rec_sent_after(seg->xmit_time, end, pcb->rec.newest_time, pcb->rec.newest_end)) {
    pcb->rec.newest_time = seg->xmit_time;
    pcb->rec.newest_end = end;
    pcb->rec.newest_rtt = rtt;
    pcb->rec.newest_valid = 1;
  }
}

void
tcp_rec_sent(struct tcp_pcb *pcb, struct tcp_seg *seg, u8_t again, u32_t now)
{
  u32_t len = TCP_TCPLEN(seg);

  LWIP_ASSERT("only segments with data are recovered", len != 0);
  if (again) {
    LWIP_ASSERT("no retransmission of a received segment", (seg->state & TCP_SEG_SACKED) == 0);
    LWIP_ASSERT("no second copy in flight", (seg->state & TCP_SEG_REXMITTED) == 0);
    if (seg->state & TCP_SEG_LOST) {
      LWIP_ASSERT("lost segments", pcb->rec.lost_pending > 0);
      pcb->rec.lost_pending--;
    }
    seg->state |= TCP_SEG_REXMITTED;
    pcb->rec.rexmitted += len;
    if (seg->rexmits < 0xFF) {
      seg->rexmits++;
    }
    if (seg == pcb->unacked) {
      pcb->rtime = 0;
    }
  } else {
    seg->state = 0;
    pcb->rec.outstanding += len;
  }
  seg->xmit_time = now;
  if (pcb->flags & TF_INFR) {
    pcb->rec.sent += len;
  }
}

void
tcp_rec_acked(struct tcp_pcb *pcb, struct tcp_seg *seg)
{
  u32_t len = TCP_TCPLEN(seg);

  if (!(seg->state & TCP_SEG_SACKED)) {
    rec_delivered(pcb, seg, ack.now);
  }
  rec_forget(pcb, seg);
  LWIP_ASSERT("acknowledged data was in flight", pcb->rec.outstanding >= len);
  pcb->rec.outstanding -= len;
}

/* Every segment in flight goes back to the send queue */
void
tcp_rec_requeue(struct tcp_pcb *pcb)
{
  struct tcp_seg *seg;

  for (seg = pcb->unacked; seg != NULL; seg = seg->next) {
    seg->state = 0;
    if (seg->rexmits < 0xFF) {
      seg->rexmits++;
    }
  }
  pcb->rec.outstanding = pcb->rec.sacked = pcb->rec.lost = pcb->rec.rexmitted = pcb->rec.dup_bytes = 0;
  pcb->rec.sacked_segs = pcb->rec.lost_pending = 0;
  pcb->rec.timer = TCP_REC_TIMER_NONE;
  pcb->rec.probe_out = 0;
}

void
tcp_rec_requeue_first(struct tcp_pcb *pcb, struct tcp_seg *seg)
{
  rec_forget(pcb, seg);
  LWIP_ASSERT("the segment was in flight", pcb->rec.outstanding >= TCP_TCPLEN(seg));
  pcb->rec.outstanding -= TCP_TCPLEN(seg);
  if (seg->rexmits < 0xFF) {
    seg->rexmits++;
  }
}

static u32_t
rec_cube_root(u64_t value)
{
  u64_t root = 0, next;
  int bit;

  for (bit = 20; bit >= 0; bit--) {
    next = root | ((u64_t)1 << bit);
    if (next * next * next <= value) {
      root = next;
    }
  }
  return (u32_t)root;
}

static void
rec_reduce(struct tcp_pcb *pcb)
{
  u32_t window = LWIP_MIN(pcb->cwnd, LWIP_MAX(pcb->snd_wnd, pcb->mss));

  pcb->rec.w_max = window < pcb->rec.w_max ? (u32_t)((u64_t)window * 17 / 20) : window;
  pcb->ssthresh = (tcpwnd_size_t)LWIP_MAX((u64_t)window * 7 / 10, 2U * pcb->mss);
  pcb->rec.epoch_valid = 0;
}

/* RFC 9406: leave slow start when the round trips grow, before the queue in the path overflows */
static void
rec_watch_start(struct tcp_pcb *pcb, u32_t ackno)
{
  u32_t limit;

  if (!pcb->rec.round_valid || TCP_SEQ_GEQ(ackno, pcb->rec.round_end)) {
    pcb->rec.last_rtt = pcb->rec.round_valid ? pcb->rec.round_rtt : 0xFFFFFFFF;
    pcb->rec.round_rtt = 0xFFFFFFFF;
    pcb->rec.round_samples = 0;
    pcb->rec.round_end = pcb->snd_nxt;
    pcb->rec.round_valid = 1;
    if (pcb->rec.slow_rounds != 0 && ++pcb->rec.slow_rounds > 5) {
      pcb->ssthresh = pcb->cwnd;
      pcb->rec.slow_rounds = 0;
      return;
    }
  }
  if (!ack.rtt_valid) {
    return;
  }
  pcb->rec.round_rtt = LWIP_MIN(pcb->rec.round_rtt, ack.rtt);
  if (pcb->rec.round_samples < 8) {
    pcb->rec.round_samples++;
  }
  if (pcb->rec.round_samples < 8 || pcb->rec.last_rtt == 0xFFFFFFFF) {
    return;
  }
  if (pcb->rec.slow_rounds != 0) {
    if (pcb->rec.round_rtt < pcb->rec.slow_rtt) {
      pcb->rec.slow_rounds = 0;
    }
    return;
  }
  limit = LWIP_MIN(LWIP_MAX(pcb->rec.last_rtt / 8, 4000), 16000);
  if (pcb->rec.round_rtt >= pcb->rec.last_rtt + limit) {
    pcb->rec.slow_rtt = pcb->rec.round_rtt;
    pcb->rec.slow_rounds = 1;
  }
}

static void
rec_grow(struct tcp_pcb *pcb, u32_t now)
{
  u32_t acked = ack.acked, room, elapsed;
  u64_t distance, delta, cubic, target;

  if (pcb->cwnd < pcb->ssthresh) {
    room = pcb->ssthresh - pcb->cwnd;
    if (pcb->rec.slow_rounds != 0) {
      acked = LWIP_MAX(acked / 4, 1);
    }
    TCP_WND_INC(pcb->cwnd, LWIP_MIN(room, acked));
    if (acked <= room) {
      return;
    }
    acked -= room;
  }

  if (!pcb->rec.epoch_valid) {
    pcb->rec.epoch_valid = 1;
    pcb->rec.epoch = now;
    pcb->rec.w_est = pcb->cwnd;
    if (pcb->rec.w_max < pcb->cwnd) {
      pcb->rec.w_max = pcb->cwnd;
    }
    pcb->rec.k = rec_cube_root((u64_t)(pcb->rec.w_max - pcb->cwnd) * 2500000000U / pcb->mss);
  }

  /* W_cubic(t) = 0.4 * (t - K)^3 + W_max, in segments and seconds */
  elapsed = (now - pcb->rec.epoch + pcb->rec.srtt) / 1000;
  distance = LWIP_MIN(elapsed > pcb->rec.k ? elapsed - pcb->rec.k : pcb->rec.k - elapsed, 100000);
  delta = distance * distance * distance / 2500000 * pcb->mss / 1000;
  if (elapsed > pcb->rec.k) {
    cubic = pcb->rec.w_max + delta;
  } else {
    cubic = pcb->rec.w_max > delta ? pcb->rec.w_max - delta : 0;
  }

  /* The window a Reno connection with the same reduction would have: 9/17 of a segment per round trip */
  pcb->rec.w_est_part += acked;
  if (pcb->rec.w_est < pcb->rec.w_max) {
    target = (u64_t)pcb->rec.w_est_part * pcb->mss * 9 / 17 / pcb->cwnd;
  } else {
    target = (u64_t)pcb->rec.w_est_part * pcb->mss / pcb->cwnd;
  }
  if (target != 0) {
    pcb->rec.w_est += (u32_t)target;
    pcb->rec.w_est_part = 0;
  }

  target = LWIP_MIN(LWIP_MAX(cubic, (u64_t)pcb->rec.w_est), (u64_t)pcb->cwnd * 3 / 2);
  if (target > pcb->cwnd) {
    pcb->rec.grow_part += (target - pcb->cwnd) * acked;
    delta = pcb->rec.grow_part / pcb->cwnd;
    pcb->rec.grow_part %= pcb->cwnd;
    TCP_WND_INC(pcb->cwnd, (tcpwnd_size_t)LWIP_MIN(delta, target - pcb->cwnd));
  }
}

void
tcp_rec_set_rto(struct tcp_pcb *pcb)
{
  u32_t rto;

  if (!pcb->rec.srtt_valid) {
    pcb->rto = pcb->rec.initial_rto;
    return;
  }
  rto = pcb->rec.srtt + LWIP_MIN(pcb->rec.rttvar, REC_MAX_RTO_US / 4) * 4;
  rto = LWIP_MAX(rto, TCP_MIN_RTO * 1000U);
  rto = LWIP_MIN(rto, REC_MAX_RTO_US);
  /* The timer may be about to tick */
  pcb->rto = (s16_t)((rto + TCP_SLOW_INTERVAL * 1000U - 1) / (TCP_SLOW_INTERVAL * 1000U) + 1);
}

static void
rec_measure(struct tcp_pcb *pcb)
{
  u32_t rtt = LWIP_MIN(ack.rtt, REC_MAX_RTO_US), error;

  if (!pcb->rec.srtt_valid) {
    pcb->rec.srtt = rtt;
    pcb->rec.rttvar = rtt / 2;
    pcb->rec.srtt_valid = 1;
  } else {
    error = rtt > pcb->rec.srtt ? rtt - pcb->rec.srtt : pcb->rec.srtt - rtt;
    pcb->rec.rttvar = pcb->rec.rttvar - pcb->rec.rttvar / 4 + error / 4;
    pcb->rec.srtt = pcb->rec.srtt - pcb->rec.srtt / 8 + rtt / 8;
  }
}

void
tcp_rec_begin_ack(struct tcp_pcb *pcb)
{
  ack.acked = ack.delivered = 0;
  ack.rtt_valid = 0;
  ack.now = TCP_CLOCK_US();
  ack.pipe = tcp_rec_pipe(pcb);
}

void
tcp_rec_connected(struct tcp_pcb *pcb)
{
  if (ack.rtt_valid) {
    rec_measure(pcb);
  }
  tcp_rec_set_rto(pcb);
}

void
tcp_rec_clear_sacks(void)
{
  ack.count = 0;
}

void
tcp_rec_add_sack(u32_t left, u32_t right)
{
  if (ack.count < LWIP_ARRAYSIZE(ack.blocks)) {
    ack.blocks[ack.count].left = left;
    ack.blocks[ack.count].right = right;
    ack.count++;
  }
}

static void
rec_read_sacks(struct tcp_pcb *pcb, u32_t ackno, u32_t now)
{
  struct rec_block *block = ack.blocks;
  struct tcp_seg *seg;
  u32_t start, end;
  u32_t highest;
  u8_t i, used = 0;

  ack.dsack = 0;
  if (ack.count == 0) {
    return;
  }
  if (TCP_SEQ_LEQ(block[0].right, ackno) ||
      (ack.count > 1 && TCP_SEQ_GEQ(block[0].left, block[1].left) && TCP_SEQ_LEQ(block[0].right, block[1].right))) {
    ack.dsack = TCP_SEQ_LT(block[0].left, block[0].right);
  }
  for (i = 0; i < ack.count; i++) {
    if (TCP_SEQ_LT(block[i].left, block[i].right) && TCP_SEQ_GT(block[i].right, ackno) &&
        TCP_SEQ_LEQ(block[i].right, pcb->snd_nxt)) {
      block[used++] = block[i];
    }
  }
  if (used == 0) {
    return;
  }
  highest = block[0].right;
  for (i = 1; i < used; i++) {
    if (TCP_SEQ_GT(block[i].right, highest)) {
      highest = block[i].right;
    }
  }
  for (seg = pcb->unacked; seg != NULL; seg = seg->next) {
    if (seg->state & TCP_SEG_SACKED) {
      continue;
    }
    start = SEQ_OF(seg);
    end = END_OF(seg);
    if (TCP_SEQ_GT(end, highest)) {
      break;
    }
    for (i = 0; i < used; i++) {
      if (TCP_SEQ_GEQ(start, block[i].left) && TCP_SEQ_LEQ(end, block[i].right)) {
        rec_delivered(pcb, seg, now);
        rec_forget(pcb, seg);
        seg->state = TCP_SEG_SACKED;
        pcb->rec.sacked += TCP_TCPLEN(seg);
        pcb->rec.sacked_segs++;
        break;
      }
    }
  }
}

/* RFC 8985, 6.2 steps 4 and 5; returns how long the youngest suspect may still be on its way */
static u32_t
rec_detect(struct tcp_pcb *pcb, u32_t now)
{
  struct tcp_seg *seg;
  u32_t window, wait = 0;
  s32_t left;

  if (!pcb->rec.newest_valid || !pcb->rec.min_rtt_valid ||
      (pcb->rec.sacked == 0 && pcb->rec.rexmitted == 0 && pcb->rec.lost == 0)) {
    return 0;
  }
  if (!pcb->rec.reordering && ((pcb->flags & (TF_INFR | TF_RTO)) || pcb->rec.sacked_segs >= REC_DUPACKS)) {
    window = 0;
  } else {
    window = (u32_t)LWIP_MIN((u64_t)pcb->rec.min_rtt * pcb->rec.window_steps / 4, (u64_t)pcb->rec.srtt);
  }
  for (seg = pcb->unacked; seg != NULL; seg = seg->next) {
    if ((seg->state & TCP_SEG_SACKED) || (seg->state & (TCP_SEG_LOST | TCP_SEG_REXMITTED)) == TCP_SEG_LOST ||
        !rec_sent_after(pcb->rec.newest_time, pcb->rec.newest_end, seg->xmit_time, END_OF(seg))) {
      if (seg->rexmits == 0 && (s32_t)(seg->xmit_time - pcb->rec.newest_time) > 0) {
        /* So were all that follow */
        break;
      }
      continue;
    }
    left = (s32_t)(seg->xmit_time + pcb->rec.newest_rtt + window - now);
    if (left <= 0) {
      rec_mark_lost(pcb, seg);
    } else {
      wait = LWIP_MAX(wait, (u32_t)left);
    }
  }
  return wait;
}

static void
rec_enter(struct tcp_pcb *pcb)
{
  pcb->rec.end = pcb->snd_nxt;
  pcb->rec.start_flight = LWIP_MAX(pcb->rec.outstanding - pcb->rec.sacked + ack.delivered, 1);
  pcb->rec.delivered = pcb->rec.sent = 0;
  pcb->rec.probe_out = 0;
  rec_reduce(pcb);
  tcp_set_flags(pcb, TF_INFR);
}

static void
rec_pace(struct tcp_pcb *pcb, u8_t safe)
{
  u32_t pipe = tcp_rec_pipe(pcb), count;
  u64_t share;

  pcb->rec.delivered += ack.delivered;
  if (pipe > pcb->ssthresh) {
    share = ((u64_t)pcb->rec.delivered * pcb->ssthresh + pcb->rec.start_flight - 1) / pcb->rec.start_flight;
    count = share > pcb->rec.sent ? (u32_t)(share - pcb->rec.sent) : 0;
  } else {
    count = pcb->rec.delivered > pcb->rec.sent ? pcb->rec.delivered - pcb->rec.sent : 0;
    count = LWIP_MAX(count, ack.delivered);
    if (safe) {
      count += pcb->mss;
    }
    count = LWIP_MIN(count, pcb->ssthresh - pipe);
  }
  if (pcb->rec.sent == 0) {
    count = LWIP_MAX(count, pcb->mss);
  }
  pcb->cwnd = (tcpwnd_size_t)LWIP_MAX(pipe + count, pcb->mss);
}

static void
rec_arm(struct tcp_pcb *pcb, u8_t timer, u32_t due)
{
  pcb->rec.timer = timer;
  pcb->rec.due = due;
}

/* RFC 8985, 7.2 */
void
tcp_rec_arm_probe(struct tcp_pcb *pcb, u32_t now)
{
  u32_t wait;

  if (pcb->rec.timer == TCP_REC_TIMER_PROBE) {
    pcb->rec.timer = TCP_REC_TIMER_NONE;
  }
  if (pcb->rec.timer != TCP_REC_TIMER_NONE || !(pcb->flags & TF_SACK) || (pcb->flags & (TF_INFR | TF_RTO)) ||
      pcb->state < ESTABLISHED || pcb->unacked == NULL || pcb->rec.lost != 0 || pcb->rec.sacked != 0 ||
      pcb->rec.probe_out || pcb->nrtx != 0 || !pcb->rec.srtt_valid) {
    return;
  }
  wait = 2 * pcb->rec.srtt;
  if (pcb->unacked->next == NULL) {
    wait += TCP_MAX_ACK_DELAY * 1000U;
  }
  if (wait < (u32_t)pcb->rto * TCP_SLOW_INTERVAL * 1000U) {
    rec_arm(pcb, TCP_REC_TIMER_PROBE, now + wait);
  }
}

void
tcp_rec_end_ack(struct tcp_pcb *pcb, u32_t ackno, u32_t acked, u8_t duplicate)
{
  u32_t now = ack.now, wait = 0, lost_before, room;
  u8_t repaired = 0;

  ack.acked = acked;
  if (ackno == pcb->lastack && (pcb->flags & TF_SACK)) {
    rec_read_sacks(pcb, ackno, now);
  } else {
    ack.dsack = 0;
  }
  if (ack.rtt_valid) {
    rec_measure(pcb);
  }
  if (acked != 0) {
    pcb->nrtx = 0;
    tcp_rec_set_rto(pcb);
    pcb->rtime = pcb->unacked == NULL ? -1 : 0;
  }
  if (ack.dsack && !pcb->rec.probe_again) {
    /* The peer has it twice, so the first copy was late and not lost */
    pcb->rec.reordering = 1;
  }
  if (ack.dsack && pcb->rec.window_steps < 0xFF && !pcb->rec.window_raised) {
    pcb->rec.window_steps++;
    pcb->rec.window_raised = 1;
  }

  /* RFC 8985, 7.4: nobody received the probe twice, so it filled a hole that nothing else reported */
  if (pcb->rec.probe_out && TCP_SEQ_GEQ(ackno, pcb->rec.probe_end)) {
    if (!pcb->rec.probe_again || ack.dsack || (acked == 0 && duplicate && ack.count == 0)) {
      pcb->rec.probe_out = 0;
    } else if (TCP_SEQ_GT(ackno, pcb->rec.probe_end)) {
      pcb->rec.probe_out = 0;
      repaired = 1;
    }
  }

  if ((pcb->flags & TF_INFR) && TCP_SEQ_GEQ(ackno, pcb->rec.end)) {
    tcp_clear_flags(pcb, TF_INFR);
    pcb->cwnd = pcb->ssthresh;
    pcb->rec.window_raised = 0;
    pcb->rec.dup_bytes = 0;
    pcb->dupacks = 0;
  }
  if ((pcb->flags & TF_RTO) && TCP_SEQ_GEQ(ackno, pcb->rto_end)) {
    tcp_clear_flags(pcb, TF_RTO);
    pcb->rec.window_raised = 0;
  }

  lost_before = pcb->rec.lost;
  if (pcb->rec.timer == TCP_REC_TIMER_REORDER) {
    pcb->rec.timer = TCP_REC_TIMER_NONE;
  }
  if (pcb->flags & TF_SACK) {
    wait = rec_detect(pcb, now);
  } else if (acked != 0) {
    pcb->dupacks = 0;
    pcb->rec.dup_bytes -= LWIP_MIN(pcb->rec.dup_bytes, acked);
    if ((pcb->flags & TF_INFR) && pcb->unacked != NULL && !(pcb->unacked->state & TCP_SEG_LOST)) {
      rec_mark_lost(pcb, pcb->unacked);
    }
  } else if (duplicate && pcb->unacked != NULL) {
    if (pcb->dupacks < 0xFF) {
      pcb->dupacks++;
    }
    if (!(pcb->flags & TF_RTO)) {
      if (pcb->rec.dup_bytes + pcb->mss <= pcb->rec.outstanding) {
        pcb->rec.dup_bytes += pcb->mss;
        ack.delivered += pcb->mss;
      }
      if (pcb->dupacks == REC_DUPACKS && !(pcb->flags & TF_INFR) && !(pcb->unacked->state & TCP_SEG_LOST)) {
        rec_mark_lost(pcb, pcb->unacked);
      }
    }
  }

  if (!(pcb->flags & (TF_INFR | TF_RTO)) && pcb->rec.lost != 0) {
    rec_enter(pcb);
  } else if (repaired && !(pcb->flags & (TF_INFR | TF_RTO))) {
    rec_reduce(pcb);
    pcb->cwnd = LWIP_MIN(pcb->cwnd, pcb->ssthresh);
  }
  if (pcb->flags & TF_INFR) {
    rec_pace(pcb, acked != 0 && pcb->rec.lost <= lost_before);
  } else if (acked != 0 && (pcb->rec.limited || (pcb->cwnd < pcb->ssthresh && ack.pipe * 2 >= pcb->cwnd))) {
    rec_grow(pcb, now);
    room = (u32_t)LWIP_MIN((u64_t)LWIP_MIN(pcb->cwnd, pcb->snd_wnd_max) * 2, TCP_WND_LIMIT);
    if (room > pcb->snd_buf_max) {
      pcb->snd_buf = (tcpwnd_size_t)(pcb->snd_buf + room - pcb->snd_buf_max);
      pcb->snd_buf_max = (tcpwnd_size_t)room;
    }
  }
  if (acked != 0 && pcb->cwnd < pcb->ssthresh && !(pcb->flags & TF_INFR)) {
    rec_watch_start(pcb, ackno);
  }
  if (wait != 0) {
    rec_arm(pcb, TCP_REC_TIMER_REORDER, now + wait);
  }
  tcp_rec_arm_probe(pcb, now);
  rec_check(pcb);
}

/* The retransmission timer expired with data in flight (RFC 6298, 5.4 to 5.6) */
void
tcp_rec_timeout(struct tcp_pcb *pcb)
{
  struct tcp_seg *seg;
  u32_t rto;

  LWIP_ASSERT("data in flight", pcb->unacked != NULL);
  if (pcb->nrtx == 0 && !(pcb->flags & (TF_INFR | TF_RTO))) {
    rec_reduce(pcb);
  }
  pcb->rec.epoch_valid = 0;
  if (pcb->unacked->state & TCP_SEG_SACKED) {
    /* The peer dropped what it had reported */
    for (seg = pcb->unacked; seg != NULL; seg = seg->next) {
      if (seg->state & TCP_SEG_SACKED) {
        rec_forget(pcb, seg);
      }
    }
  }
  for (seg = pcb->unacked; seg != NULL; seg = seg->next) {
    if (!(seg->state & TCP_SEG_SACKED) && (seg->state & (TCP_SEG_LOST | TCP_SEG_REXMITTED)) != TCP_SEG_LOST) {
      rec_mark_lost(pcb, seg);
    }
  }
  pcb->rec.dup_bytes = 0;
  pcb->rec.timer = TCP_REC_TIMER_NONE;
  pcb->rec.probe_out = 0;
  pcb->dupacks = 0;
  pcb->cwnd = pcb->mss;
  tcp_clear_flags(pcb, TF_INFR);
  tcp_set_flags(pcb, TF_RTO);
  pcb->rto_end = pcb->snd_nxt;

  tcp_rec_set_rto(pcb);
  if (pcb->nrtx < 0xFF) {
    ++pcb->nrtx;
  }
  rto = (u32_t)pcb->rto << rec_backoff[LWIP_MIN(pcb->nrtx, LWIP_ARRAYSIZE(rec_backoff) - 1)];
  pcb->rto = (s16_t)LWIP_MIN(rto, 0x7FFF);
  pcb->rtime = 0;
  rec_check(pcb);
  LWIP_ASSERT("nothing is on its way after a timeout", tcp_rec_pipe(pcb) == 0);
  tcp_output(pcb);
}

void
tcp_rec_tmr(void)
{
  struct tcp_pcb *pcb;
  u32_t now = TCP_CLOCK_US(), wait;
  u8_t timer;

  for (pcb = tcp_active_pcbs; pcb != NULL; pcb = pcb->next) {
    if (pcb->rec.timer == TCP_REC_TIMER_NONE || (s32_t)(now - pcb->rec.due) < 0) {
      continue;
    }
    timer = pcb->rec.timer;
    pcb->rec.timer = TCP_REC_TIMER_NONE;
    if (pcb->unacked == NULL) {
      continue;
    }
    if (timer == TCP_REC_TIMER_PROBE) {
      pcb->rec.probe_again = tcp_output_probe(pcb);
      pcb->rec.probe_out = 1;
      pcb->rec.probe_end = pcb->snd_nxt;
      pcb->rtime = 0;
      continue;
    }
    ack.delivered = 0;
    wait = rec_detect(pcb, now);
    if (wait != 0) {
      rec_arm(pcb, TCP_REC_TIMER_REORDER, now + wait);
    }
    if (pcb->rec.lost_pending != 0) {
      if (!(pcb->flags & (TF_INFR | TF_RTO))) {
        rec_enter(pcb);
      }
      if (pcb->flags & TF_INFR) {
        rec_pace(pcb, 0);
      }
      tcp_output(pcb);
    }
    rec_check(pcb);
  }
}

/* The application took data: a window that a round trip of its reading nearly fills holds the peer up */
void
tcp_rec_received(struct tcp_pcb *pcb, u32_t len)
{
#if LWIP_WND_SCALE
  u32_t now, window;

  if (!pcb->rec.srtt_valid || !(pcb->flags & TF_WND_SCALE) || pcb->rcv_wnd_max >= TCP_WND_LIMIT) {
    return;
  }
  now = TCP_CLOCK_US();
  pcb->rcv_copied += len;
  if (now - pcb->rcv_epoch < pcb->rec.srtt) {
    return;
  }
  window = (u32_t)LWIP_MIN((u64_t)pcb->rcv_copied * 2, TCP_WND_LIMIT);
  if (now - pcb->rcv_epoch < pcb->rec.srtt * 2 && window > pcb->rcv_wnd_max) {
    pcb->rcv_wnd = (tcpwnd_size_t)(pcb->rcv_wnd + window - pcb->rcv_wnd_max);
    pcb->rcv_wnd_max = (tcpwnd_size_t)window;
  }
  LWIP_ASSERT("the free window is part of the window", pcb->rcv_wnd <= pcb->rcv_wnd_max);
  pcb->rcv_copied = 0;
  pcb->rcv_epoch = now;
#else
  LWIP_UNUSED_ARG(pcb);
  LWIP_UNUSED_ARG(len);
#endif
}

void
tcp_rec_init(struct tcp_pcb *pcb)
{
  memset(&pcb->rec, 0, sizeof(pcb->rec));
  pcb->rec.window_steps = 1;
  pcb->rec.initial_rto = LWIP_TCP_RTO_TIME / TCP_SLOW_INTERVAL;
}

#endif /* LWIP_TCP */
