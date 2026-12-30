/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     PPP client: vectors of RFC 2759 and RFC 3079, whole sessions, refusals, lost and hostile frames
 * COPYRIGHT:   Copyright 2026 LiberNT
 */
#include "rasman.h"
#include "md4.h"
#include "sha1.h"

static int Failures, Checks;
#define CHECK(c) do { Checks++; if (!(c)) { Failures++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

static struct
{
    /* What the server does */
    USHORT Auth;
    UCHAR Algorithm;
    BOOLEAN Insist, Mute, MuteNetwork, BadProof, NoIpv6, NoDns, Mppe, RejectMppe, EapSuccessOnly, PeerMagicLoop, Renewed;
    ULONG Fail;
    /* What it saw */
    PPP Ppp;
    PPP_EVENT Events[16];
    ULONG EventCount, Frames, Requests[4];
    ULONGLONG Now;
    PPP_CREDENTIALS Credentials;
    UCHAR Challenge[16], Peer[16], Response[24], Id;
    BOOLEAN Authenticated;
    CHAR Name[600];
    PPP_MPPE Send, Receive;
    UCHAR Last[PPP_MAX_FRAME];
    ULONG LastLength;
    UCHAR Queue[64][PPP_MAX_FRAME];
    ULONG QueueLength[64], Head, Tail;
} S;

static UCHAR Seed;
static VOID Random(PVOID Buffer, ULONG Length) { PUCHAR p = Buffer; while (Length--) *p++ = (UCHAR)(Seed = Seed * 5 + 113); }
static VOID Notify(PVOID Context, PPP_EVENT Event) { (void)Context; CHECK(S.EventCount < 16); S.Events[S.EventCount++ & 15] = Event; }

static VOID Say(USHORT Protocol, UCHAR Code, UCHAR Id, const VOID *Data, ULONG Length)
{
    UCHAR *Frame = S.Queue[S.Head % 64];
    assert(S.Head - S.Tail < 64);
    Frame[0] = 0xFF; Frame[1] = 3; Frame[2] = Protocol >> 8; Frame[3] = (UCHAR)Protocol; Frame[4] = Code; Frame[5] = Id;
    Frame[6] = (Length + 4) >> 8; Frame[7] = (UCHAR)(Length + 4);
    if (Length) memcpy(Frame + 8, Data, Length);
    S.QueueLength[S.Head++ % 64] = Length + 8;
}

static VOID ServerRequests(VOID)
{
    static const UCHAR Address[] = {3, 6, 10, 77, 0, 1}, Id6[] = {1, 10, 0, 0, 0, 0, 0, 0, 0, 1}, Mppe[] = {18, 6, 1, 0, 0, 0x40};
    S.Authenticated = TRUE;
    if (S.MuteNetwork) return;
    Say(PPP_IPCP, 1, 50, Address, 6);
    if (!S.NoIpv6) Say(PPP_IPV6CP, 1, 51, Id6, 10);
    if (S.Mppe) Say(PPP_CCP, 1, 52, Mppe, 6);
}

static VOID AskLogon(VOID)
{
    UCHAR Data[64];
    memset(S.Challenge, 0x5A, 16);
    if (S.Auth == PPP_CHAP) { Data[0] = 16; memcpy(Data + 1, S.Challenge, 16); memcpy(Data + 17, "LAB", 3); Say(PPP_CHAP, 1, 9, Data, 20); }
    if (S.Auth == PPP_EAP) { if (S.EapSuccessOnly) Say(PPP_EAP, 3, 1, NULL, 0); else { Data[0] = 1; Say(PPP_EAP, 1, 1, Data, 1); } }
    if (!S.Auth) ServerRequests();
}

static ULONG Proof(PCHAR Text)
{
    /* The test makes the proof the way the client checks it: by trying every digit */
    static const CHAR Digits[] = "0123456789ABCDEF";
    MD4_CTX Md4; SHA_CTX Sha; UCHAR Hash[16]; ULONG Digest[5], First[5], Hashed[5], i;
    MD4Init(&Md4); MD4Update(&Md4, (UCHAR *)S.Credentials.Password, 2 * wcslen(S.Credentials.Password)); MD4Final(&Md4); memcpy(Hash, Md4.digest, 16);
    MD4Init(&Md4); MD4Update(&Md4, Hash, 16); MD4Final(&Md4);
    A_SHAInit(&Sha); A_SHAUpdate(&Sha, Md4.digest, 16); A_SHAUpdate(&Sha, S.Response, 24); A_SHAUpdate(&Sha, (UCHAR *)"Magic server to client signing constant", 39); A_SHAFinal(&Sha, First);
    A_SHAInit(&Sha); A_SHAUpdate(&Sha, S.Peer, 16); A_SHAUpdate(&Sha, S.Challenge, 16); A_SHAUpdate(&Sha, (UCHAR *)S.Credentials.User, strlen(S.Credentials.User)); A_SHAFinal(&Sha, Hashed);
    A_SHAInit(&Sha); A_SHAUpdate(&Sha, (UCHAR *)First, 20); A_SHAUpdate(&Sha, (UCHAR *)Hashed, 8); A_SHAUpdate(&Sha, (UCHAR *)"Pad to make it do more than one iteration", 41); A_SHAFinal(&Sha, Digest);
    strcpy(Text, "S=");
    for (i = 0; i < 40; i++) Text[2 + i] = Digits[((UCHAR *)Digest)[i / 2] >> (i & 1 ? 0 : 4) & 15];
    strcpy(Text + 42, " M=Welcome");
    if (S.BadProof) Text[20] ^= 1;
    return strlen(Text);
}

static BOOLEAN JudgeLogon(const UCHAR *Value, const UCHAR *Name, ULONG NameLength)
{
    UCHAR Want[24], Send[16], Receive[16];
    memcpy(S.Peer, Value, 16); memcpy(S.Response, Value + 24, 24); memcpy(S.Name, Name, NameLength); S.Name[NameLength] = 0;
    MsChapNtResponse(S.Challenge, S.Peer, &S.Credentials, Want);
    MsChapMasterKeys(&S.Credentials, S.Response, Send, Receive);
    MppeInitialize(&S.Receive, Send); MppeInitialize(&S.Send, Receive);
    return !memcmp(Want, S.Response, 24) && !S.Fail;
}

static VOID Send(PVOID Context, const UCHAR *Frame, ULONG Length)
{
    const UCHAR *P = Frame + 4, *Data = Frame + 8, *o;
    USHORT Protocol = Frame[2] << 8 | Frame[3];
    UCHAR Out[PPP_MAX_FRAME], Reject[PPP_MAX_FRAME];
    ULONG Size, n = 0, r = 0;
    CHAR Text[128];

    CHECK(Context == &S);
    CHECK(Frame[0] == 0xFF && Frame[1] == 3);
    CHECK(Length >= 8 && (ULONG)(P[2] << 8 | P[3]) == Length - 4);
    memcpy(S.Last, Frame, Length); S.LastLength = Length; S.Frames++;
    if (S.Mute || (S.MuteNetwork && Protocol != PPP_LCP && Protocol != PPP_CHAP)) { if (P[0] == 1) S.Requests[0]++; return; }
    Size = Length - 8;
    if (Protocol == PPP_LCP)
    {
        if (P[0] == 1)
        {
            UCHAR Mine[] = {1, 4, 5, 120, 3, 5, S.Auth >> 8, (UCHAR)S.Auth, S.Algorithm, 5, 6, 1, 2, 3, 4}, Two[] = {3, 4, S.Auth >> 8, (UCHAR)S.Auth};
            Say(PPP_LCP, 2, P[1], Data, Size);
            if (S.PeerMagicLoop) { memcpy(Mine + 11, &S.Ppp.Magic, 4); S.PeerMagicLoop = FALSE; }
            if (S.Requests[0]++ == 0 && !S.Renewed)
            {
                if (S.Algorithm) Say(PPP_LCP, 1, 40, Mine, sizeof(Mine));
                else if (S.Auth) Say(PPP_LCP, 1, 40, Two, 4);
                else Say(PPP_LCP, 1, 40, Mine, 4);
            }
        }
        else if (P[0] == 2) AskLogon();
        else if (P[0] == 3)
        {
            if (Data[0] == 5) { UCHAR Again[] = {3, 5, S.Auth >> 8, (UCHAR)S.Auth, S.Algorithm, 5, 6, 0, 0, 0, 0}; memcpy(Again + 7, Data + 2, 4); Say(PPP_LCP, 1, 42, Again, sizeof(Again)); return; }
            if (!S.Insist) { S.Auth = Data[2] << 8 | Data[3]; S.Algorithm = Data[1] == 5 ? Data[4] : 0; }
            { UCHAR Again[] = {3, S.Algorithm ? 5 : 4, S.Auth >> 8, (UCHAR)S.Auth, S.Algorithm}; Say(PPP_LCP, 1, 41, Again, Again[1]); }
        }
        else if (P[0] == 5) Say(PPP_LCP, 6, P[1], NULL, 0);
        return;
    }
    if (Protocol == PPP_PAP)
    {
        memcpy(S.Name, Data, Size); S.Name[Size] = 0;
        if (S.Fail) Say(PPP_PAP, 3, P[1], "", 1); else { Say(PPP_PAP, 2, P[1], "", 1); ServerRequests(); }
        return;
    }
    if (Protocol == PPP_CHAP)
    {
        CHECK(P[0] == 2 && P[1] == 9);
        if (S.Algorithm == 5) { CHECK(Data[0] == 16); memcpy(S.Name, Data + 17, Size - 17); S.Name[Size - 17] = 0; Say(PPP_CHAP, S.Fail ? 4 : 3, 9, NULL, 0); if (!S.Fail) ServerRequests(); return; }
        CHECK(Data[0] == 49);
        if (JudgeLogon(Data + 1, Data + 50, Size - 50)) { Say(PPP_CHAP, 3, 9, Text, Proof(Text)); ServerRequests(); }
        else { sprintf(Text, "E=%u R=0 C=00112233445566778899AABBCCDDEEFF V=3 M=E=1 No", S.Fail); Say(PPP_CHAP, 4, 9, Text, strlen(Text)); }
        return;
    }
    if (Protocol == PPP_EAP)
    {
        CHECK(P[0] == 2);
        if (Data[0] == 1)
        {
            memcpy(S.Name, Data + 1, Size - 1); S.Name[Size - 1] = 0;
            Out[0] = 13; Say(PPP_EAP, 1, 2, Out, 1);    /* a method the client does not know */
        }
        else if (Data[0] == 3)
        {
            CHECK(Data[1] == 26);
            Out[0] = 26; Out[1] = 1; Out[2] = 7; Out[3] = 0; Out[4] = 24; Out[5] = 16; memcpy(Out + 6, S.Challenge, 16); memcpy(Out + 22, "LAB", 3);
            Say(PPP_EAP, 1, 3, Out, 25);
        }
        else if (Data[0] == 26 && Data[1] == 2)
        {
            CHECK(Data[2] == 7 && Data[5] == 49 && (ULONG)(Data[3] << 8 | Data[4]) == Size - 1);
            Out[0] = 26; Out[2] = 7;
            if (JudgeLogon(Data + 6, Data + 55, Size - 55)) { Out[1] = 3; n = Proof(Text); }
            else { Out[1] = 4; n = sprintf(Text, "E=%u R=0 V=3 M=No", S.Fail); }
            Out[3] = 0; Out[4] = (UCHAR)(n + 4); memcpy(Out + 5, Text, n); Say(PPP_EAP, 1, 4, Out, n + 5);
        }
        else if (Data[0] == 26 && Data[1] == 3) { Say(PPP_EAP, 3, 4, NULL, 0); ServerRequests(); }
        else if (Data[0] == 26 && Data[1] == 4) Say(PPP_EAP, 4, 4, NULL, 0);
        return;
    }
    if (P[0] != 1) return;
    CHECK(S.Authenticated);
    if (Protocol == PPP_IPV6CP && S.NoIpv6) { Out[0] = Protocol >> 8; Out[1] = (UCHAR)Protocol; memcpy(Out + 2, P, Length - 4); Say(PPP_LCP, 8, 60, Out, Length - 2); return; }
    if (Protocol == PPP_CCP && S.RejectMppe) { Say(PPP_CCP, 4, P[1], Data, Size); return; }
    for (o = Data; Protocol == PPP_IPCP && o < Data + Size; o += o[1])
    {
        static const UCHAR Address[] = {10, 77, 0, 2}, Dns[] = {10, 77, 0, 1};
        if (o[0] == 3 && memcmp(o + 2, Address, 4)) { Out[n] = 3; Out[n + 1] = 6; memcpy(Out + n + 2, Address, 4); n += 6; }
        else if (o[0] == 129 && !S.NoDns && memcmp(o + 2, Dns, 4)) { Out[n] = 129; Out[n + 1] = 6; memcpy(Out + n + 2, Dns, 4); n += 6; }
        else if (o[0] > 129 || (o[0] == 129 && S.NoDns)) { memcpy(Reject + r, o, 6); r += 6; }
    }
    if (r) Say(Protocol, 4, P[1], Reject, r);
    else if (n) Say(Protocol, 3, P[1], Out, n);
    else Say(Protocol, 2, P[1], Data, Size);
}

static VOID Begin(USHORT Auth, UCHAR Algorithm, ULONG Allow)
{
    static const char Password[] = "clientPass";
    ULONG i;
    memset(&S, 0, sizeof(S));
    PppInitialize(&S.Ppp);
    S.Auth = Auth; S.Algorithm = Algorithm; S.Ppp.Allow = Allow; S.Now = 1000; Seed = 1;
    S.Ppp.Context = &S; S.Ppp.Send = Send; S.Ppp.Notify = Notify; S.Ppp.Random = Random; S.Ppp.WantIpv4 = S.Ppp.WantIpv6 = TRUE;
    strcpy(S.Ppp.Credentials.User, "User");
    for (i = 0; Password[i]; i++) S.Ppp.Credentials.Password[i] = Password[i];
    S.Credentials = S.Ppp.Credentials;
}

static VOID Pump(VOID)
{
    ULONG Length;
    while (S.Head != S.Tail) { S.Tail++; CHECK(!PppReceive(&S.Ppp, S.Queue[(S.Tail - 1) % 64], S.QueueLength[(S.Tail - 1) % 64], &Length, S.Now)); }
}
static VOID Run(VOID) { PppStart(&S.Ppp, S.Now); Pump(); }
static BOOLEAN Saw(PPP_EVENT Event) { ULONG i; for (i = 0; i < S.EventCount; i++) if (S.Events[i] == Event) return TRUE; return FALSE; }

static VOID Traffic(BOOLEAN Encrypted)
{
    UCHAR Buffer[PPP_HEADROOM + 40], Frame[64], *p;
    ULONG Length, Got, i;
    for (i = 0; i < 3; i++)
    {
        memset(Buffer, 0x11, sizeof(Buffer)); Buffer[PPP_HEADROOM] = 0x45;
        p = PppWrap(&S.Ppp, Buffer + PPP_HEADROOM, 40, &Length);
        CHECK(p && Length == (Encrypted ? 48u : 44u) && p[0] == 0xFF && p[1] == 3 && p[3] == (Encrypted ? 0xFD : 0x21));
        if (!p) return;
        if (Encrypted)
        {
            CHECK((p[4] & 0xF0) == 0x90 && p[5] == i);
            CHECK(MppeDecrypt(&S.Receive, p[4] << 8 | p[5], p + 6, Length - 6) && p[7] == 0x21 && p[8] == 0x45 && p[9] == 0x11);
        }
    }
    /* Back, with both headers compressed */
    memset(Frame, 0x22, sizeof(Frame)); Frame[0] = 0x21; Frame[1] = 0x45;
    p = PppReceive(&S.Ppp, Frame, 41, &Got, S.Now);
    CHECK(Encrypted ? !p : p == Frame + 1 && Got == 40);
    Frame[0] = 0x57;
    CHECK(!PppReceive(&S.Ppp, Frame, 41, &Got, S.Now));
    if (Encrypted)
    {
        UCHAR Saved[64];
        memset(Frame, 0x22, sizeof(Frame)); Frame[0] = 0xFD; Frame[3] = 0x21; Frame[4] = 0x45;
        MppeEncrypt(&S.Send, Frame + 1, Frame + 3, 41); memcpy(Saved, Frame, 64);
        p = PppReceive(&S.Ppp, Frame, 44, &Got, S.Now); CHECK(p == Frame + 4 && Got == 40 && p[0] == 0x45 && p[39] == 0x22);
        CHECK(!PppReceive(&S.Ppp, Saved, 44, &Got, S.Now));     /* sent twice */
        for (i = 0; i < 300; i++) { memset(Frame, 0x33, sizeof(Frame)); Frame[0] = 0xFD; Frame[3] = 0x21; Frame[4] = 0x45; MppeEncrypt(&S.Send, Frame + 1, Frame + 3, 41); }
        p = PppReceive(&S.Ppp, Frame, 44, &Got, S.Now); CHECK(p && p[0] == 0x45 && p[39] == 0x33);     /* 299 were lost */
    }
}

static VOID Vectors(VOID)
{
    static const UCHAR Auth[] = {0x5B, 0x5D, 0x7C, 0x7D, 0x7B, 0x3F, 0x2F, 0x3E, 0x3C, 0x2C, 0x60, 0x21, 0x32, 0x26, 0x26, 0x28};
    static const UCHAR Peer[] = {0x21, 0x40, 0x23, 0x24, 0x25, 0x5E, 0x26, 0x2A, 0x28, 0x29, 0x5F, 0x2B, 0x3A, 0x33, 0x7C, 0x7E};
    static const UCHAR Want[] = {0x82, 0x30, 0x9E, 0xCD, 0x8D, 0x70, 0x8B, 0x5E, 0xA0, 0x8F, 0xAA, 0x39, 0x81, 0xCD, 0x83, 0x54, 0x42, 0x33, 0x11, 0x4A, 0x3D, 0x85, 0xD6, 0xDF};
    static const UCHAR SendStart[] = {0x8B, 0x7C, 0xDC, 0x14, 0x9B, 0x99, 0x3A, 0x1B, 0xA1, 0x18, 0xCB, 0x15, 0x3F, 0x56, 0xDC, 0xCB};
    static const UCHAR Session[] = {0x40, 0x5C, 0xB2, 0x24, 0x7A, 0x79, 0x56, 0xE6, 0xE2, 0x11, 0x00, 0x7A, 0xE2, 0x7B, 0x22, 0xD4};
    static const char Proof[] = "S=407A5589115FD0D6209F510FE9C04566932CDA56";
    UCHAR Response[24], First[16], Second[16];
    PPP_MPPE Mppe;
    BOOLEAN Retry;
    ULONG Same;

    Begin(0, 0, 0);
    MsChapNtResponse(Auth, Peer, &S.Credentials, Response);
    CHECK(!memcmp(Response, Want, 24));
    CHECK(MsChapCheckSuccess(Auth, Peer, &S.Credentials, Response, (const UCHAR *)Proof, 42));
    CHECK(!MsChapCheckSuccess(Auth, Peer, &S.Credentials, Response, (const UCHAR *)Proof, 41));
    CHECK(!MsChapCheckSuccess(Peer, Auth, &S.Credentials, Response, (const UCHAR *)Proof, 42));
    MsChapMasterKeys(&S.Credentials, Response, First, Second);
    MppeInitialize(&Mppe, First);
    /* RFC 3079 3.5.3 names the server's send key, the client receives with it */
    Same = !memcmp(Second, SendStart, 16);
    if (Same) MppeInitialize(&Mppe, Second);
    CHECK(Same);
    CHECK(!memcmp(Mppe.Key, Session, 16));
    CHECK(MsChapErrorCode((const UCHAR *)"E=649 R=1 V=3", 13, &Retry) == 649 && Retry);
    CHECK(MsChapErrorCode((const UCHAR *)"R=0 E=648", 9, &Retry) == 648 && !Retry);
    CHECK(MsChapErrorCode((const UCHAR *)"nothing", 7, &Retry) == 691 && !Retry);
}

int main(void)
{
    ULONG i, n, Got, Address, Dns;
    UCHAR Echo[] = {0xC0, 0x21, 9, 77, 0, 10, 0, 0, 0, 0, 1, 2}, Renew[] = {1, 4, 5, 120};
    UCHAR Noise[128], Unknown[] = {0x80, 0x99, 1, 1, 0, 4};

    setvbuf(stdout, NULL, _IONBF, 0);
    Vectors();

    memcpy(&Address, "\x0a\x4d\x00\x02", 4); memcpy(&Dns, "\x0a\x4d\x00\x01", 4);
    Begin(PPP_CHAP, 0x81, PPP_ALLOW_MSCHAP2);
    strcpy(S.Ppp.Credentials.Domain, "DOM");
    Run();
    CHECK(S.EventCount == 3 && S.Events[0] == PppAuthenticating && S.Events[1] == PppAuthenticated && S.Events[2] == PppNetworkUp);
    CHECK(!strcmp(S.Name, "DOM\\User"));
    CHECK(!strcmp(S.Ppp.Reply, "Welcome"));
    CHECK(S.Ppp.Address == Address && S.Ppp.PeerAddress == Dns && S.Ppp.Dns[0] == Dns && !S.Ppp.Dns[1] && !S.Ppp.Wins[0]);
    CHECK(S.Ppp.PeerInterfaceId[7] == 1 && !(S.Ppp.InterfaceId[0] & 2));
    CHECK(S.Ppp.PeerMru == 1400 && !PppDeadline(&S.Ppp));
    Traffic(FALSE);
    n = S.Frames;
    CHECK(!PppReceive(&S.Ppp, Echo, sizeof(Echo), &Got, S.Now) && S.Frames == n + 1 && S.Last[4] == 10 && S.Last[5] == 77 && S.Last[13] == 2 && !memcmp(S.Last + 8, &S.Ppp.Magic, 4));
    CHECK(!PppReceive(&S.Ppp, Unknown, sizeof(Unknown), &Got, S.Now) && S.Last[3] == 0x21 && S.Last[4] == 8 && S.Last[8] == 0x80 && S.Last[9] == 0x99);
    PppStop(&S.Ppp, ERROR_USER_DISCONNECTION, S.Now);
    CHECK(S.EventCount == 3 && PppDeadline(&S.Ppp) == S.Now + 3000);
    Pump();
    CHECK(S.EventCount == 4 && S.Events[3] == PppClosed && S.Ppp.Error == ERROR_USER_DISCONNECTION && !PppDeadline(&S.Ppp));

    /* The server starts over in the middle */
    Begin(PPP_CHAP, 0x81, PPP_ALLOW_MSCHAP2); Run();
    S.Auth = 0; S.Algorithm = 0; S.Renewed = TRUE;
    Say(PPP_LCP, 1, 99, Renew, 4); Pump();
    CHECK(S.Ppp.Up && S.EventCount == 6 && S.Events[5] == PppNetworkUp);
    Say(PPP_LCP, 5, 100, NULL, 0); Pump();
    CHECK(S.Ppp.Closed && S.Ppp.Error == ERROR_DISCONNECTION && S.Last[4] == 6);

    /* Everything the client may be asked for, and what it refuses */
    Begin(PPP_PAP, 0, PPP_ALLOW_PAP); Run(); CHECK(S.Ppp.Up && !strcmp(S.Name, "\x04User\x0a" "clientPass"));
    Begin(PPP_PAP, 0, PPP_ALLOW_PAP); S.Fail = 1; Run(); CHECK(S.Ppp.Closed && S.Ppp.Error == ERROR_AUTHENTICATION_FAILURE);
    Begin(PPP_PAP, 0, PPP_ALLOW_MSCHAP2); Run(); CHECK(S.Ppp.Up && S.Auth == PPP_CHAP);
    Begin(PPP_PAP, 0, PPP_ALLOW_MSCHAP2); S.Insist = TRUE; Run(); CHECK(S.Ppp.Closed && S.Ppp.Error == ERROR_PEER_REFUSED_AUTH && !S.Name[0]);
    Begin(PPP_CHAP, 5, PPP_ALLOW_CHAP); Run(); CHECK(S.Ppp.Up && !S.Ppp.SendMppe.Ready);
    Begin(PPP_CHAP, 5, PPP_ALLOW_CHAP); S.Ppp.WantMppe = S.Ppp.RequireMppe = TRUE; Run(); CHECK(S.Ppp.Closed && S.Ppp.Error == ERROR_NO_REMOTE_ENCRYPTION);
    Begin(0, 0, PPP_ALLOW_MSCHAP2); Run(); CHECK(S.Ppp.Up);
    Begin(0, 0, PPP_ALLOW_MSCHAP2); S.Ppp.RequireAuth = TRUE; Run(); CHECK(S.Ppp.Closed && S.Ppp.Error == 628 && !Saw(PppAuthenticated) && !Saw(PppNetworkUp));
    Begin(PPP_CHAP, 0x81, PPP_ALLOW_MSCHAP2); S.Ppp.RequireAuth = TRUE; Run(); CHECK(S.Ppp.Up);
    S.Auth = 0; S.Algorithm = 0; S.Renewed = TRUE;
    Say(PPP_LCP, 1, 99, Renew, 4); Pump(); CHECK(S.Ppp.Closed && !S.Ppp.Up && S.Ppp.Error == 628);
    Begin(PPP_EAP, 0, PPP_ALLOW_EAP); Run(); CHECK(S.Ppp.Up && !strcmp(S.Name, "User") && S.Ppp.SendMppe.Ready);
    Begin(PPP_EAP, 0, PPP_ALLOW_EAP); S.Fail = 691; Run(); CHECK(S.Ppp.Closed && S.Ppp.Error == 691);
    Begin(PPP_EAP, 0, PPP_ALLOW_EAP); S.BadProof = TRUE; Run(); CHECK(S.Ppp.Closed && S.Ppp.Error == ERROR_UNABLE_TO_AUTHENTICATE_SERVER);
    Begin(PPP_EAP, 0, PPP_ALLOW_EAP); S.EapSuccessOnly = TRUE; Run(); CHECK(S.Ppp.Closed && S.Ppp.Error == ERROR_UNABLE_TO_AUTHENTICATE_SERVER);
    Begin(PPP_CHAP, 0x81, PPP_ALLOW_MSCHAP2); S.BadProof = TRUE; Run(); CHECK(S.Ppp.Closed && S.Ppp.Error == ERROR_UNABLE_TO_AUTHENTICATE_SERVER && !Saw(PppAuthenticated));
    Begin(PPP_CHAP, 0x81, PPP_ALLOW_MSCHAP2); S.Fail = 648; Run(); CHECK(S.Ppp.Closed && S.Ppp.Error == 648);
    Begin(PPP_CHAP, 0x81, PPP_ALLOW_MSCHAP2); S.NoIpv6 = S.NoDns = TRUE; Run(); CHECK(S.Ppp.Up && S.Ppp.Ipv6cp.State == CpRefused && !S.Ppp.Dns[0]);
    Begin(PPP_CHAP, 0x81, PPP_ALLOW_MSCHAP2); S.Ppp.WantIpv4 = FALSE; S.NoIpv6 = TRUE; Run(); CHECK(S.Ppp.Closed && S.Ppp.Error == ERROR_PPP_CP_REJECTED);
    Begin(PPP_CHAP, 0x81, PPP_ALLOW_MSCHAP2); S.PeerMagicLoop = TRUE; Run(); CHECK(S.Ppp.Up);

    Begin(PPP_CHAP, 0x81, PPP_ALLOW_MSCHAP2); S.Ppp.WantMppe = S.Ppp.RequireMppe = S.Mppe = TRUE; Run(); CHECK(S.Ppp.Up && S.Ppp.Ccp.State == CpOpened); Traffic(TRUE);
    Begin(PPP_CHAP, 0x81, PPP_ALLOW_MSCHAP2); S.Ppp.WantMppe = S.Ppp.RequireMppe = S.RejectMppe = TRUE; Run(); CHECK(S.Ppp.Closed && S.Ppp.Error == ERROR_NO_REMOTE_ENCRYPTION);
    Begin(PPP_CHAP, 0x81, PPP_ALLOW_MSCHAP2); S.Ppp.WantMppe = S.RejectMppe = TRUE; Run(); CHECK(S.Ppp.Up && S.Ppp.Ccp.State == CpRefused); Traffic(FALSE);

    /* No answers: ten requests three seconds apart, then the end */
    Begin(PPP_CHAP, 0x81, PPP_ALLOW_MSCHAP2); S.Mute = TRUE; Run();
    for (i = 0; !S.Ppp.Closed && i < 50; i++) { CHECK(PppDeadline(&S.Ppp) == S.Now + 3000); PppTimer(&S.Ppp, S.Now + 2999); S.Now += 3000; PppTimer(&S.Ppp, S.Now); }
    CHECK(i == 10 && S.Requests[0] == 10 && S.Ppp.Error == ERROR_PPP_NO_RESPONSE && S.EventCount == 1);
    Begin(PPP_CHAP, 0x81, PPP_ALLOW_MSCHAP2); S.MuteNetwork = TRUE; Run(); CHECK(S.Ppp.Authenticated && !S.Ppp.Up);
    for (i = 0; !S.Ppp.Closed && i < 50; i++) { S.Now = PppDeadline(&S.Ppp); CHECK(S.Now != 0); PppTimer(&S.Ppp, S.Now); Pump(); }
    CHECK(S.Ppp.Closed && S.Ppp.Error == ERROR_PPP_CP_REJECTED);
    Begin(PPP_CHAP, 0x81, PPP_ALLOW_MSCHAP2); Run(); S.Mute = TRUE; PppStop(&S.Ppp, ERROR_USER_DISCONNECTION, S.Now);
    S.Now += 3000; PppTimer(&S.Ppp, S.Now); CHECK(!S.Ppp.Closed); S.Now += 3000; PppTimer(&S.Ppp, S.Now); CHECK(S.Ppp.Closed && S.Ppp.Error == ERROR_USER_DISCONNECTION);

    /* Frames nobody meant, in every phase: bounds are the sanitizer's to check */
    srand(7);
    for (i = 0; i < 200000; i++)
    {
        static const USHORT Protocols[] = {PPP_LCP, PPP_PAP, PPP_CHAP, PPP_EAP, PPP_CCP, PPP_IPCP, PPP_IPV6CP, PPP_COMPRESSED, PPP_IP, PPP_IPV6};
        USHORT Protocol = Protocols[rand() % 10];
        PUCHAR Exact;

        if (i % 50 == 0) { Begin(PPP_CHAP, i % 100 ? 0x81 : 5, 15); S.Ppp.WantMppe = S.Mppe = TRUE; if (i % 150) Run(); else PppStart(&S.Ppp, S.Now); S.Mute = TRUE; }
        n = 2 + rand() % 60;
        for (Got = 0; Got < n; Got++) Noise[Got] = rand() % 3 ? rand() % 20 : rand();
        Noise[0] = Protocol >> 8; Noise[1] = (UCHAR)Protocol;
        if (n >= 6) { Noise[4] = 0; Noise[5] = rand() % 4 ? n - 2 : rand() % 70; }
        Exact = malloc(n); memcpy(Exact, Noise, n);
        S.EventCount = 0;
        PppReceive(&S.Ppp, Exact, n, &Got, S.Now);
        free(Exact);
    }

    printf("ppp: %d checks, %d failures\n", Checks, Failures);
    return Failures != 0;
}
