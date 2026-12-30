/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Sends over a simulated path that loses, delays and reorders chosen segments
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <lwip/priv/tcp_priv.h>
#include <lwip/ip.h>
#include "../hostwdk/include/hostcheck.h"

#define DELAY       10
#define SEGMENT     1000
#define PEER_ISS    70000
#define MAX_PACKETS 40000
#define MAX_BYTES   (80 * 1024 * 1024)

typedef struct { unsigned Due, Sequence, Length; u8_t Flags, Data[SEGMENT]; } PACKET;
typedef struct { unsigned Due, Ack, Sacks[8]; u8_t Count, Flags; } REPLY;

unsigned int HostChecks, HostCheckFailures;
unsigned int TestClock;
const ip_addr_t ip_addr_any = {0};
struct ip_globals ip_data;
static struct netif Interface;
static struct tcp_pcb *Pcb;

static PACKET Path[MAX_PACKETS];
static REPLY Back[MAX_PACKETS];
static unsigned PathHead, PathTail, BackHead, BackTail;
static unsigned Now, Start, Written, Total, Finished, Resets, Aborts, AcksOnly;
static unsigned Sent[8 * 1024], SentCount, Again, Highest;
static unsigned Received, Ranges[256][2], RangeCount, Last;
static int Sack, Renege;
static unsigned (*Fate)(unsigned Offset, unsigned Try);
static u8_t Tries[MAX_BYTES / SEGMENT + 2];
static unsigned First;

/* The other direction: what the peer has sent, and what our acknowledgements let it send */
static unsigned Fed, FedAck, FedWindow, FedSince, Read, Holes, SackLines;
static struct { unsigned Due, Ack, Window; } Grants[MAX_PACKETS];
static unsigned GrantHead, GrantTail;

struct netif *ip4_route(const ip4_addr_t *Address) { return &Interface; }
struct netif *netif_get_by_index(u8_t Index) { return NULL; }
u8_t ip4_addr_isbroadcast_u32(u32_t Address, const struct netif *Netif) { return 0; }
void tcp_timer_needed(void) {}
void LibTCPInitialRto(struct tcp_pcb *pcb) {}

static u8_t Pattern(unsigned Offset) { return (u8_t)(Offset * 31 + (Offset >> 8) * 7 + (Offset >> 16)); }
static unsigned Keep(unsigned Offset, unsigned Try) { return DELAY; }

err_t ip4_output_if(struct pbuf *Packet, const ip4_addr_t *Source, const ip4_addr_t *Destination,
                    u8_t Ttl, u8_t Tos, u8_t Protocol, struct netif *Netif)
{
    struct tcp_hdr *Header = Packet->payload;
    unsigned Skip = TCPH_HDRLEN_BYTES(Header), Length = Packet->tot_len - Skip, Sequence = lwip_ntohl(Header->seqno);
    unsigned Wait, i;
    PACKET *Entry;

    if (TCPH_FLAGS(Header) & TCP_RST)
    {
        Resets = Now;
        return ERR_OK;
    }
    if (TCPH_FLAGS(Header) & TCP_SYN)
    {
        First = Sequence + 1;
        return ERR_OK;
    }
    if (!Length && !(TCPH_FLAGS(Header) & TCP_FIN))
    {
        const u8_t *Option = (const u8_t *)(Header + 1);

        AcksOnly++;
        if (Skip >= TCP_HLEN + 12 && Option[2] == 5)
            SackLines++;
        HOST_CHECK(GrantTail - GrantHead < MAX_PACKETS);
        Grants[GrantTail % MAX_PACKETS].Due = Now + DELAY;
        Grants[GrantTail % MAX_PACKETS].Ack = lwip_ntohl(Header->ackno) - (PEER_ISS + 1);
        Grants[GrantTail++ % MAX_PACKETS].Window = (unsigned)lwip_ntohs(Header->wnd) << TCP_RCV_SCALE;
        return ERR_OK;
    }
    Sequence -= First;
    HOST_CHECK(Length <= SEGMENT);
    if (SentCount < LWIP_ARRAYSIZE(Sent))
        Sent[SentCount] = Now;
    SentCount++;
    if (Sequence < Highest)
        Again++;
    Highest = LWIP_MAX(Highest, Sequence + Length);
    Wait = Fate(Sequence / SEGMENT, Tries[Sequence / SEGMENT]++);
    if (!Wait)
        return ERR_OK;
    HOST_CHECK(PathTail - PathHead < MAX_PACKETS);
    Entry = &Path[PathTail++ % MAX_PACKETS];
    Entry->Due = Now + Wait;
    Entry->Sequence = Sequence;
    Entry->Length = Length;
    pbuf_copy_partial(Packet, Entry->Data, (u16_t)Length, (u16_t)Skip);
    for (i = PathTail - 1; i != PathHead && Path[i % MAX_PACKETS].Due < Path[(i - 1) % MAX_PACKETS].Due; i--)
    {
        PACKET Swap = Path[i % MAX_PACKETS];

        Path[i % MAX_PACKETS] = Path[(i - 1) % MAX_PACKETS];
        Path[(i - 1) % MAX_PACKETS] = Swap;
    }
    return ERR_OK;
}

static void Input(unsigned Sequence, unsigned Ack, u8_t Flags, const u8_t *Options, unsigned OptionLength, unsigned Length)
{
    struct pbuf *Packet = pbuf_alloc(PBUF_RAW, (u16_t)(TCP_HLEN + OptionLength + Length), PBUF_RAM);
    struct tcp_hdr *Header = Packet->payload;

    memset(Packet->payload, 0, Packet->len);
    Header->src = lwip_htons(80);
    Header->dest = lwip_htons(Pcb->local_port);
    Header->seqno = lwip_htonl(Sequence);
    Header->ackno = lwip_htonl(Ack);
    TCPH_HDRLEN_FLAGS_SET(Header, (TCP_HLEN + OptionLength) / 4, Flags);
    Header->wnd = lwip_htons(0xFFFF);
    if (OptionLength)
        memcpy(Header + 1, Options, OptionLength);
    if (Length)
    {
        u8_t *Data = (u8_t *)(Header + 1) + OptionLength;
        unsigned i;

        for (i = 0; i < Length; i++)
            Data[i] = Pattern(Sequence - (PEER_ISS + 1) + i);
    }
    IP_ADDR4(&ip_data.current_iphdr_dest, 10, 0, 0, 1);
    IP_ADDR4(&ip_data.current_iphdr_src, 10, 0, 0, 2);
    ip_data.current_netif = ip_data.current_input_netif = &Interface;
    tcp_input(Packet, &Interface);
}

static void Answer(const REPLY *Reply)
{
    u8_t Options[40] = {1, 1, 5, 0};
    unsigned i, Edge, Length = 0;

    if (Reply->Count)
    {
        Options[3] = (u8_t)(2 + Reply->Count * 8);
        for (i = 0; i < Reply->Count * 2u; i++)
        {
            Edge = lwip_htonl(Reply->Sacks[i] + First);
            memcpy(Options + 4 + i * 4, &Edge, 4);
        }
        Length = 4 + Reply->Count * 8;
    }
    Input(PEER_ISS + 1, Reply->Ack + First, TCP_ACK, Options, Length, 0);
}

static void Acknowledge(int Duplicate, unsigned Left, unsigned Right)
{
    REPLY *Reply = &Back[BackTail++ % MAX_PACKETS];
    unsigned i;

    HOST_CHECK(BackTail - BackHead < MAX_PACKETS);
    memset(Reply, 0, sizeof(*Reply));
    Reply->Due = Now + DELAY;
    Reply->Ack = Received;
    if (!Sack)
        return;
    if (Duplicate)
    {
        Reply->Sacks[0] = Left;
        Reply->Sacks[1] = Right;
        Reply->Count = 1;
    }
    /* The range that changed last comes first (RFC 2018, 4) */
    for (i = 0; i < RangeCount && Reply->Count < 3; i++)
    {
        unsigned Index = (Last + i) % RangeCount;

        Reply->Sacks[Reply->Count * 2] = Ranges[Index][0];
        Reply->Sacks[Reply->Count * 2 + 1] = Ranges[Index][1];
        Reply->Count++;
    }
}

static void Arrive(const PACKET *Packet)
{
    unsigned Left = Packet->Sequence, Right = Left + Packet->Length, i, j, Bad = 0;

    for (i = 0; i < Packet->Length; i++)
        Bad += Packet->Data[i] != Pattern(Left + i);
    HOST_CHECK_MSG(!Bad, "%u wrong bytes at %u", Bad, Left);
    if (Right <= Received)
    {
        Acknowledge(1, Left, Right);
        return;
    }
    if (Left <= Received)
    {
        Received = Right;
    }
    else
    {
        for (i = 0; i < RangeCount && Ranges[i][1] < Left; i++);
        if (i < RangeCount && Ranges[i][0] <= Left && Ranges[i][1] >= Right)
        {
            Acknowledge(1, Left, Right);
            return;
        }
        if (i < RangeCount && Ranges[i][0] <= Right)
        {
            Ranges[i][0] = LWIP_MIN(Ranges[i][0], Left);
            Ranges[i][1] = LWIP_MAX(Ranges[i][1], Right);
        }
        else
        {
            HOST_CHECK(RangeCount < LWIP_ARRAYSIZE(Ranges));
            for (j = RangeCount++; j > i; j--)
                memcpy(Ranges[j], Ranges[j - 1], sizeof(Ranges[j]));
            Ranges[i][0] = Left;
            Ranges[i][1] = Right;
        }
        Last = i;
        if (i + 1 < RangeCount && Ranges[i][1] >= Ranges[i + 1][0])
        {
            Ranges[i][1] = Ranges[i + 1][1];
            for (j = i + 1; j + 1 < RangeCount; j++)
                memcpy(Ranges[j], Ranges[j + 1], sizeof(Ranges[j]));
            RangeCount--;
        }
    }
    while (RangeCount && Ranges[0][0] <= Received)
    {
        Received = LWIP_MAX(Received, Ranges[0][1]);
        for (j = 0; j + 1 < RangeCount; j++)
            memcpy(Ranges[j], Ranges[j + 1], sizeof(Ranges[j]));
        RangeCount--;
        Last = 0;
    }
    if (Received == Total && !Finished)
        Finished = Now;
    Acknowledge(0, 0, 0);
    if (Renege && RangeCount >= 1 && Ranges[0][1] - Ranges[0][0] >= 5 * SEGMENT)
    {
        RangeCount = 0;
        Renege = 0;
    }
}

static void OnError(void *Context, err_t Error)
{
    Aborts = Now;
    Pcb = NULL;
}

static err_t OnConnected(void *Context, struct tcp_pcb *Connected, err_t Error) { return ERR_OK; }

static void Fill(void)
{
    static u8_t Data[SEGMENT];
    unsigned i, Length;

    while (Written < Total && tcp_sndbuf(Pcb) >= SEGMENT)
    {
        Length = LWIP_MIN(SEGMENT, Total - Written);
        for (i = 0; i < Length; i++)
            Data[i] = Pattern(Written + i);
        if (tcp_write(Pcb, Data, (u16_t)Length, TCP_WRITE_FLAG_COPY) != ERR_OK)
            break;
        Written += Length;
    }
    tcp_output(Pcb);
}

static void Step(void)
{
    Now++;
    TestClock = Now * 1000;
    while (PathHead != PathTail && Path[PathHead % MAX_PACKETS].Due <= Now)
        Arrive(&Path[PathHead++ % MAX_PACKETS]);
    while (Pcb && BackHead != BackTail && Back[BackHead % MAX_PACKETS].Due <= Now)
    {
        REPLY Reply = Back[BackHead++ % MAX_PACKETS];

        Answer(&Reply);
        if (Pcb && Written < Total)
            Fill();
    }
    if (Now % TCP_TMR_INTERVAL == 0)
        tcp_tmr();
}

static void Begin(unsigned Bytes, int UseSack, unsigned (*Plan)(unsigned, unsigned))
{
    static const u8_t Options[] = {2, 4, SEGMENT >> 8, SEGMENT & 0xFF, 1, 1, 4, 2, 1, 3, 3, 8};
    ip_addr_t Peer;
    unsigned i;

    /* The clock wraps in every run */
    Now = 0xFFFFFFFF / 1000 - 300;
    Now -= Now % 100;
    TestClock = Now * 1000;
    PathHead = PathTail = BackHead = BackTail = Written = Finished = Resets = Aborts = AcksOnly = 0;
    Fed = FedAck = FedWindow = FedSince = Read = Holes = SackLines = GrantHead = GrantTail = 0;
    SentCount = Again = Highest = Received = RangeCount = Last = 0;
    memset(Tries, 0, sizeof(Tries));
    Renege = 0;
    Total = Bytes;
    Sack = UseSack;
    Fate = Plan;
    Pcb = tcp_new();
    IP_ADDR4(&Interface.ip_addr, 10, 0, 0, 1);
    IP_ADDR4(&Peer, 10, 0, 0, 2);
    Interface.mtu = 1500;
    tcp_err(Pcb, OnError);
    tcp_nagle_disable(Pcb);
    HOST_CHECK(tcp_connect(Pcb, &Peer, 80, OnConnected) == ERR_OK);
    for (i = 0; i < 2 * DELAY; i++)
        Step();
    if (UseSack)
        Input(PEER_ISS, First, TCP_SYN | TCP_ACK, Options, sizeof(Options), 0);
    else
        Input(PEER_ISS, First, TCP_SYN | TCP_ACK, (const u8_t[]){2, 4, SEGMENT >> 8, SEGMENT & 0xFF, 1, 3, 3, 4}, 8, 0);
    HOST_CHECK(Pcb && Pcb->state == ESTABLISHED && Pcb->mss == SEGMENT);
    AcksOnly = 0;
    Start = Now;
    Fill();
}

static unsigned Run(unsigned Limit)
{
    while (Pcb && !Finished && Now - Start < Limit)
        Step();
    HOST_CHECK_MSG(Finished, "%u of %u bytes after %u ms, %u sent again", Received, Total, Now - Start, Again);
    return Now - Start;
}

static void End(void)
{
    unsigned i;

    for (i = 0; i < 4 * DELAY; i++)
        Step();
    if (Pcb)
    {
        HOST_CHECK(!Finished || (Pcb->unacked == NULL && Pcb->unsent == NULL && Pcb->rtime == -1));
        tcp_abandon(Pcb, 0);
    }
    Pcb = NULL;
    HOST_CHECK(tcp_active_pcbs == NULL);
}

static unsigned FiveLost(unsigned Offset, unsigned Try)
{
    return !Try && (Offset == 20 || Offset == 23 || Offset == 24 || Offset == 31 || Offset == 36) ? 0 : DELAY;
}

static unsigned TwoLost(unsigned Offset, unsigned Try) { return !Try && (Offset == 20 || Offset == 25) ? 0 : DELAY; }
static unsigned TwiceLost(unsigned Offset, unsigned Try) { return Offset == 20 && Try < 2 ? 0 : DELAY; }
static unsigned FirstLost(unsigned Offset, unsigned Try) { return Try ? DELAY : 0; }
static unsigned AllLost(unsigned Offset, unsigned Try) { return 0; }
static unsigned EndLost(unsigned Offset, unsigned Try) { return Offset >= 5 && !Try ? 0 : DELAY; }
static unsigned TwoLate(unsigned Offset, unsigned Try) { return Offset == 20 || Offset == 60 ? DELAY + 3 : DELAY; }
static unsigned OneLost(unsigned Offset, unsigned Try) { return Offset == 20 && !Try ? 0 : DELAY; }

static unsigned Seed;
static unsigned Random(unsigned Offset, unsigned Try)
{
    Seed = Seed * 1103515245 + 12345;
    return (Seed >> 16) % 100 == 0 ? 0 : DELAY;
}

static void Losses(void)
{
    unsigned Time;

    Begin(100 * SEGMENT, 1, Keep);
    Time = Run(1000);
    HOST_CHECK_MSG(Again == 0 && Time <= 110, "no loss: %u ms, %u sent again", Time, Again);
    End();

    Begin(100 * SEGMENT, 1, FiveLost);
    Time = Run(5000);
    HOST_CHECK_MSG(Time <= 170, "five lost: %u ms", Time);
    HOST_CHECK_MSG(Again == 5, "five lost: %u sent again", Again);
    End();

    Begin(100 * SEGMENT, 1, TwiceLost);
    Time = Run(5000);
    HOST_CHECK_MSG(Time <= 200, "a retransmission lost: %u ms", Time);
    HOST_CHECK_MSG(Again == 2, "a retransmission lost: %u sent again", Again);
    End();

    Begin(100 * SEGMENT, 0, TwoLost);
    Time = Run(5000);
    HOST_CHECK_MSG(Time <= 200, "two lost, no SACK: %u ms", Time);
    HOST_CHECK_MSG(Again == 2, "two lost, no SACK: %u sent again", Again);
    End();

    Begin(100 * SEGMENT, 1, TwoLate);
    Time = Run(1000);
    /* Three later ones arriving first is a loss until the path is known to reorder (RFC 8985, 6.2 step 4) */
    HOST_CHECK_MSG(Again <= 1, "two late: %u sent again", Again);
    End();

    Begin(100 * SEGMENT, 1, OneLost);
    Renege = 1;
    Time = Run(5000);
    HOST_CHECK_MSG(Time <= 900, "a peer that forgets: %u ms", Time);
    End();
}

static void Tail(void)
{
    /* When Windows 11 sends the same 100 bytes again, 20 ms round trip */
    static const unsigned Windows[] = {240, 300, 600, 1200, 1200, 1200, 2400, 4800, 9600};
    unsigned Time, i, Wait, Previous;

    Begin(100, 1, FirstLost);
    Time = Run(5000);
    HOST_CHECK_MSG(Time >= 240 && Time <= 240 + DELAY + TCP_TMR_INTERVAL, "one segment lost: %u ms", Time);
    End();

    Begin(8 * SEGMENT, 1, EndLost);
    Time = Run(5000);
    HOST_CHECK_MSG(Time <= 40 + 40 + 30 + 2 * TCP_TMR_INTERVAL, "the end lost: %u ms", Time);
    HOST_CHECK_MSG(Again == 3, "the end lost: %u sent again", Again);
    End();

    Begin(100, 1, AllLost);
    while (Pcb && Now - Start < 60000)
        Step();
    HOST_CHECK_MSG(Aborts, "still alive after %u ms", Now - Start);
    HOST_CHECK_MSG(SentCount == LWIP_ARRAYSIZE(Windows), "%u times sent", SentCount);
    for (i = 0, Previous = Start; i < LWIP_ARRAYSIZE(Windows) && i < SentCount; i++)
    {
        Wait = (i + 1 < SentCount ? Sent[i + 1] : Aborts) - Previous;
        HOST_CHECK_MSG(Wait >= Windows[i] - TCP_SLOW_INTERVAL && Wait <= Windows[i] + 2 * TCP_SLOW_INTERVAL + Windows[i] / 5,
                       "wait %u is %u ms, Windows %u", i, Wait, Windows[i]);
        Previous += Wait;
    }
    End();
}

static void Throughput(void)
{
    unsigned Time;

    Seed = 1;
    Begin(10 * 1000 * SEGMENT, 1, Random);
    Time = Run(60000);
    /* What CUBIC gives at this rate, which is what Windows 11 reaches */
    HOST_CHECK_MSG(Time <= 14000, "one in a hundred lost: %u ms, %u sent again", Time, Again);
    HOST_CHECK_MSG(Again <= 130, "one in a hundred lost: %u sent again", Again);
    End();
}

static err_t OnReceive(void *Context, struct tcp_pcb *Connection, struct pbuf *Packet, err_t Error)
{
    struct pbuf *Part;
    unsigned i, Bad = 0;

    if (!Packet)
        return ERR_OK;
    for (Part = Packet; Part; Part = Part->next)
    {
        for (i = 0; i < Part->len; i++)
            Bad += ((u8_t *)Part->payload)[i] != Pattern(Read + i);
        Read += Part->len;
    }
    HOST_CHECK_MSG(!Bad, "%u wrong bytes before %u", Bad, Read);
    tcp_recved(Connection, Packet->tot_len);
    pbuf_free(Packet);
    return ERR_OK;
}

static void Windows(void)
{
    static u8_t Fed1[MAX_BYTES / SEGMENT + 2];
    unsigned Time, Bytes = 60 * 1000 * SEGMENT, Losing, Due[64], DueCount, i;

    /* 60 MB at 20 ms: 512 KB of window would take 2300 ms */
    Begin(Bytes, 1, Keep);
    Time = Run(10000);
    HOST_CHECK_MSG(Time <= 500, "large window: %u ms", Time);
    HOST_CHECK_MSG(Again == 0, "large window: %u sent again", Again);
    for (i = 0; i < 2 * DELAY; i++)
        Step();
    HOST_CHECK(Pcb && Pcb->snd_buf == Pcb->snd_buf_max && Pcb->snd_buf_max <= TCP_WND_LIMIT);
    End();

    for (Losing = 0; Losing < 2; Losing++)
    {
        Begin(100, 1, Keep);
        tcp_recv(Pcb, OnReceive);
        FedWindow = TCP_WND;
        memset(Fed1, 0, sizeof(Fed1));
        DueCount = 0;
        while (Pcb && Read < Bytes && Now - Start < 20000)
        {
            Step();
            while (GrantHead != GrantTail && Grants[GrantHead % MAX_PACKETS].Due <= Now)
            {
                unsigned Ack = Grants[GrantHead % MAX_PACKETS].Ack;

                HOST_CHECK(Ack >= FedAck);
                if (Ack != FedAck)
                    FedSince = Now;
                FedAck = Ack;
                FedWindow = Grants[GrantHead++ % MAX_PACKETS].Window;
            }
            for (i = 0; i < DueCount; i++)
            {
                if (Now - FedSince >= 2 * DELAY && Due[i] == FedAck)
                {
                    Input(PEER_ISS + 1 + Due[i], First, TCP_ACK, NULL, 0, SEGMENT);
                    memmove(&Due[i], &Due[i + 1], (--DueCount - i) * sizeof(Due[0]));
                    FedSince = Now;
                }
            }
            while (Fed < Bytes && Fed + SEGMENT <= FedAck + FedWindow)
            {
                if (Losing && Fed / SEGMENT % 9973 == 700 && DueCount < LWIP_ARRAYSIZE(Due))
                {
                    Due[DueCount++] = Fed;
                    Holes++;
                }
                else
                    Input(PEER_ISS + 1 + Fed, First, TCP_ACK, NULL, 0, SEGMENT);
                Fed += SEGMENT;
            }
        }
        Time = Now - Start;
        HOST_CHECK_MSG(Read == Bytes, "%u of %u bytes read after %u ms", Read, Bytes, Time);
        HOST_CHECK_MSG(Time <= (Losing ? 900 : 400), "receiving, %u holes: %u ms", Holes, Time);
        HOST_CHECK(!Losing == !SackLines);
        HOST_CHECK(Pcb->ooseq == NULL && Pcb->ooseq_last == NULL);
        HOST_CHECK(Pcb->rcv_wnd == Pcb->rcv_wnd_max && Pcb->rcv_wnd_max <= TCP_WND_LIMIT);
        Finished = 0;
        End();
    }
}

static void Options(void)
{
    static const u8_t Short[] = {5, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0}, Long[] = {1, 1, 5, 34, 0, 0, 0, 0}, None[] = {1, 1, 5, 2};
    u8_t Block[12] = {1, 1, 5, 10};
    unsigned Edges[][2] = {{0xFFFFF000, 0xFFFFF800}, {50000, 60000}, {5000, 2000}, {3000, 3000}, {0, 50000}, {500, 700}};
    unsigned i, Edge;

    Begin(8 * SEGMENT, 1, AllLost);
    Input(PEER_ISS + 1, First, TCP_ACK, Short, sizeof(Short), 0);
    Input(PEER_ISS + 1, First, TCP_ACK, Long, sizeof(Long), 0);
    Input(PEER_ISS + 1, First, TCP_ACK, None, sizeof(None), 0);
    for (i = 0; i < LWIP_ARRAYSIZE(Edges); i++)
    {
        Edge = lwip_htonl(First + Edges[i][0]);
        memcpy(Block + 4, &Edge, 4);
        Edge = lwip_htonl(First + Edges[i][1]);
        memcpy(Block + 8, &Edge, 4);
        Input(PEER_ISS + 1, First, TCP_ACK, Block, sizeof(Block), 0);
    }
    HOST_CHECK_MSG(SentCount == 8 && Again == 0, "%u sent, %u again after useless reports", SentCount, Again);
    End();

    /* Data held back by the Nagle algorithm does not hold back an acknowledgement */
    Begin(100, 1, AllLost);
    tcp_nagle_enable(Pcb);
    HOST_CHECK(tcp_write(Pcb, Block, 5, TCP_WRITE_FLAG_COPY) == ERR_OK);
    tcp_ack_now(Pcb);
    AcksOnly = 0;
    tcp_output(Pcb);
    HOST_CHECK(SentCount == 1);
    HOST_CHECK(AcksOnly == 1);
    End();
}

int main(void)
{
    mem_init();
    memp_init();
    tcp_init();
    Losses();
    Tail();
    Throughput();
    Windows();
    Options();
    return HOST_CHECK_DONE();
}
