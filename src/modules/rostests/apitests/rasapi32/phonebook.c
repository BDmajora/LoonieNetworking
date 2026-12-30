/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Phonebook entries, names, credentials and error codes of rasapi32
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <apitest.h>
#include <windows.h>
#include <ras.h>
#include <raserror.h>

static WCHAR Book[MAX_PATH];

static
DWORD
Make(
    LPCWSTR Name,
    DWORD Strategy,
    DWORD Options,
    DWORD Options2,
    DWORD Encryption)
{
    RASENTRYW Entry = {sizeof(Entry)};

    Entry.dwfOptions = Options;
    Entry.dwfOptions2 = Options2;
    Entry.dwType = RASET_Vpn;
    Entry.dwVpnStrategy = Strategy;
    Entry.dwEncryptionType = Encryption;
    Entry.dwfNetProtocols = RASNP_Ip | RASNP_Ipv6;
    Entry.dwFramingProtocol = RASFP_Ppp;
    lstrcpyW(Entry.szLocalPhoneNumber, L"10.0.2.2:8443");
    lstrcpyW(Entry.szDeviceType, L"vpn");
    lstrcpyW(Entry.szDeviceName, L"WAN Miniport (SSTP)");
    return RasSetEntryPropertiesW(Book, Name, &Entry, sizeof(Entry), NULL, 0);
}

static
DWORD
Read(
    LPCWSTR Name,
    RASENTRYW *Entry)
{
    DWORD Size = sizeof(*Entry);

    memset(Entry, 0, sizeof(*Entry));
    Entry->dwSize = sizeof(*Entry);
    return RasGetEntryPropertiesW(Book, Name, Entry, &Size, NULL, NULL);
}

static
void
TestSizes(void)
{
#ifdef _WIN64
    ok_int(sizeof(RASENTRYW), 6724);
    ok_int(sizeof(RASCONNW), 1388);
    ok_int(sizeof(RASCONNSTATUSW), 608);
    ok_int(sizeof(RASDEVINFOW), 296);
    ok_int(sizeof(RASENTRYNAMEW), 1048);
    ok_int(sizeof(RASDIALPARAMSW), 2120);
    ok_int(sizeof(RASCREDENTIALSW), 1068);
#endif
}

static
void
TestDevices(void)
{
    static const LPCWSTR Names[] = {L"PPPOE", L"PPTP", L"L2TP", L"IKEv2", L"SSTP"};
    RASDEVINFOW Rows[32];
    DWORD Size = 0, Count = 77, Needed, i, j;
    WCHAR Name[64];

    ok_int(RasEnumDevicesW(NULL, &Size, &Count), ERROR_BUFFER_TOO_SMALL);
    ok(Count >= ARRAYSIZE(Names) && Size == Count * sizeof(Rows[0]), "%lu devices in %lu bytes\n", Count, Size);
    Needed = Size;
    Rows[0].dwSize = sizeof(Rows[0]);
    Size = sizeof(Rows);
    ok_int(RasEnumDevicesW(Rows, &Size, &Count), ERROR_SUCCESS);
    ok_int(Size, Needed);
    for (i = 0; i < ARRAYSIZE(Names); i++)
    {
        wsprintfW(Name, L"WAN Miniport (%s)", Names[i]);
        for (j = 0; j < Count && lstrcmpW(Rows[j].szDeviceName, Name); j++);
        ok(j < Count, "No %S\n", Name);
        if (j < Count)
            ok_wstr(Rows[j].szDeviceType, i ? L"vpn" : L"pppoe");
    }
    Rows[0].dwSize = sizeof(Rows[0]);
    Size = sizeof(Rows[0]);
    ok_int(RasEnumDevicesW(Rows, &Size, &Count), ERROR_BUFFER_TOO_SMALL);
    ok_int(Size, Needed);
    Rows[0].dwSize = 5;
    Size = sizeof(Rows);
    ok_int(RasEnumDevicesW(Rows, &Size, &Count), ERROR_INVALID_SIZE);
    ok_int(RasEnumDevicesW(NULL, NULL, &Count), ERROR_INVALID_PARAMETER);
    ok_int(RasEnumDevicesW(NULL, &Size, NULL), ERROR_INVALID_PARAMETER);
}

static
void
TestDefaults(void)
{
    RASENTRYW Entry;
    DWORD Size = 0;

    ok_int(RasGetEntryPropertiesW(NULL, L"", NULL, &Size, NULL, NULL), ERROR_BUFFER_TOO_SMALL);
    ok_int(Size, sizeof(Entry));
    memset(&Entry, 0xCC, sizeof(Entry));
    Entry.dwSize = sizeof(Entry);
    ok_int(RasGetEntryPropertiesW(NULL, L"", &Entry, &Size, NULL, NULL), ERROR_SUCCESS);
    ok_hex(Entry.dwfOptions, 0x2DA50318);
    ok_hex(Entry.dwfOptions2, 0x2207);
    ok_int(Entry.dwfNetProtocols, RASNP_Ip | RASNP_Ipv6);
    ok_int(Entry.dwFramingProtocol, RASFP_Ppp);
    ok_int(Entry.dwType, RASET_Phone);
    ok_int(Entry.dwEncryptionType, ET_Optional);
    ok_int(Entry.dwDialMode, RASEDM_DialAll);
    ok_int(Entry.dwSubEntries, 1);
    ok_int(Entry.dwRedialCount, 3);
    ok_int(Entry.dwRedialPause, 60);
    ok_int(Entry.dwVpnStrategy, VS_Default);
    ok_wstr(Entry.szDeviceType, L"modem");
    ok_wstr(Entry.szDeviceName, L"");
    ok_wstr(Entry.szLocalPhoneNumber, L"");

    Entry.dwSize = 3;
    ok_int(RasGetEntryPropertiesW(NULL, L"", &Entry, &Size, NULL, NULL), ERROR_INVALID_SIZE);
    Entry.dwSize = sizeof(Entry);
    ok_int(RasGetEntryPropertiesW(NULL, L"There is no such entry", &Entry, &Size, NULL, NULL), ERROR_CANNOT_FIND_PHONEBOOK_ENTRY);
}

static
void
TestNames(void)
{
    static const struct
    {
        LPCWSTR Name;
        DWORD Error;
    } Names[] =
    {
        {L"", ERROR_INVALID_NAME}, {L"a", 0}, {L" a", 0}, {L"a ", 0}, {L".a", ERROR_INVALID_NAME}, {L"a.b", 0},
        {L"a/b", ERROR_INVALID_NAME}, {L"a\\b", ERROR_INVALID_NAME}, {L"a:b", ERROR_INVALID_NAME}, {L"a*b", ERROR_INVALID_NAME},
        {L"a?b", ERROR_INVALID_NAME}, {L"a\"b", 0}, {L"a<b", ERROR_INVALID_NAME}, {L"a|b", ERROR_INVALID_NAME}, {L"a[b]", 0},
        {L"a\tb", 0}, {L"[x", 0}, {L"\x4e2d", 0}
    };
    WCHAR Long[RAS_MaxEntryName + 2];
    ULONG i;
    DWORD Error;

    for (i = 0; i < ARRAYSIZE(Names); i++)
    {
        Error = RasValidateEntryNameW(NULL, Names[i].Name);
        ok(Error == Names[i].Error, "'%S': %lu instead of %lu\n", Names[i].Name, Error, Names[i].Error);
    }
    ok_int(RasValidateEntryNameW(NULL, NULL), ERROR_INVALID_PARAMETER);
    for (i = 0; i <= RAS_MaxEntryName; i++)
        Long[i] = L'x';
    Long[i] = 0;
    ok_int(RasValidateEntryNameW(NULL, Long), ERROR_INVALID_NAME);
    Long[i - 1] = 0;
    ok_int(RasValidateEntryNameW(NULL, Long), ERROR_SUCCESS);
}

static
void
TestEntries(void)
{
    /* What a request for certain ways to log on turns into, at the encryption types from none to the strongest */
    static const struct
    {
        DWORD Asked;
        DWORD Got[4];
        DWORD Encryption[4];
    } Logons[] =
    {
        {0, {0x28040000, 0x28041000, 0x28041000, 0x28040000}, {0, 1, 2, 3}},
        {0x20000000, {0x20000C00, 0x20001C00, 0x20001C00, 0x20000C00}, {0, 1, 2, 3}},
        {0x00000400, {0x28000400, 0x28001400, 0x28001400, 0x28000400}, {0, 1, 2, 3}},
        {0x00040000, {0x00040000, 0x00041000, 0x00041000, 0x00040000}, {0, 1, 2, 3}},
        {0x00020000, {0x00020000, 0x00021000, 0x00021000, 0x00020000}, {0, 1, 2, 3}},
        {0x20001000, {0x20001C00, 0x20001C00, 0x20001C00, 0x20000C00}, {1, 1, 2, 3}},
        {0x00000800, {0x20000C00, 0x20001C00, 0x20001C00, 0x20000C00}, {0, 1, 2, 3}},
        {0x20001800, {0x20001C00, 0x20001C00, 0x20001C00, 0x20000C00}, {1, 1, 2, 3}},
    };
    RASENTRYW Entry;
    RASENTRYNAMEW Rows[4];
    DWORD Strategy, Error, Size, Count;
    ULONG i, j;

    for (Strategy = 0; Strategy < 16; Strategy++)
    {
        Error = Make(L"Strategy", Strategy, 0, 0, ET_Optional);
        ok(Error == (Strategy == VS_Ikev2Only ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS), "Strategy %lu: %lu\n", Strategy, Error);
        if (Error)
            continue;
        ok_int(Read(L"Strategy", &Entry), ERROR_SUCCESS);
        ok_int(Entry.dwVpnStrategy, Strategy);
        ok_int(RasDeleteEntryW(Book, L"Strategy"), ERROR_SUCCESS);
    }
    ok_int(Make(L"Certificate", VS_Ikev2Only, 0, RASEO2_RequireMachineCertificates, ET_Optional), ERROR_SUCCESS);
    ok_int(RasDeleteEntryW(Book, L"Certificate"), ERROR_SUCCESS);

    for (i = 0; i < ARRAYSIZE(Logons); i++)
    {
        for (j = 0; j < 4; j++)
        {
            ok_int(Make(L"Logon", VS_SstpOnly, Logons[i].Asked, 0, j), ERROR_SUCCESS);
            ok_int(Read(L"Logon", &Entry), ERROR_SUCCESS);
            ok(Entry.dwfOptions == Logons[i].Got[j] && Entry.dwEncryptionType == Logons[i].Encryption[j],
               "%08lx with %lu: %08lx and %lu\n", Logons[i].Asked, j, Entry.dwfOptions, Entry.dwEncryptionType);
        }
    }
    ok_int(RasDeleteEntryW(Book, L"Logon"), ERROR_SUCCESS);

    ok_int(Make(L"Full", VS_SstpOnly, 0, 0, ET_Optional), ERROR_SUCCESS);
    ok_int(Make(L"Odd", VS_SstpOnly, 0, 0, ET_Optional), ERROR_SUCCESS);
    ok_int(Make(L"a/b", VS_SstpOnly, 0, 0, ET_Optional), ERROR_INVALID_NAME);
    ok_int(RasSetEntryPropertiesW(Book, L"Z", NULL, 0, NULL, 0), ERROR_INVALID_PARAMETER);
    ok_int(Read(L"full", &Entry), ERROR_SUCCESS);
    ok_wstr(Entry.szLocalPhoneNumber, L"10.0.2.2:8443");
    ok_wstr(Entry.szDeviceType, L"vpn");
    ok_wstr(Entry.szDeviceName, L"WAN Miniport (SSTP)");
    ok_int(Entry.dwType, RASET_Vpn);
    ok_int(Entry.dwRedialCount, 0);

    Rows[0].dwSize = sizeof(Rows[0]);
    Size = sizeof(Rows[0]);
    ok_int(RasEnumEntriesW(NULL, Book, Rows, &Size, &Count), ERROR_BUFFER_TOO_SMALL);
    ok_int(Size, 2 * sizeof(Rows[0]));
    ok_int(RasEnumEntriesW(NULL, Book, Rows, &Size, &Count), ERROR_SUCCESS);
    ok_int(Count, 2);
    if (Count == 2)
    {
        ok_wstr(Rows[0].szEntryName, L"Full");
        ok_wstr(Rows[1].szEntryName, L"Odd");
    }

    ok_int(RasRenameEntryW(Book, L"zz", L"yy"), ERROR_CANNOT_FIND_PHONEBOOK_ENTRY);
    ok_int(RasRenameEntryW(Book, L"Full", L"Odd"), ERROR_ALREADY_EXISTS);
    ok_int(RasRenameEntryW(Book, L"Full", L"a/b"), ERROR_INVALID_NAME);
    ok_int(RasRenameEntryW(Book, L"Full", L"Renamed"), ERROR_SUCCESS);
    ok_int(RasValidateEntryNameW(Book, L"Renamed"), ERROR_ALREADY_EXISTS);
    ok_int(RasDeleteEntryW(Book, L"Full"), ERROR_CANNOT_FIND_PHONEBOOK_ENTRY);
    ok_int(RasDeleteEntryW(Book, L"Renamed"), ERROR_SUCCESS);
    ok_int(RasDeleteEntryW(Book, L"Odd"), ERROR_SUCCESS);
}

static
void
TestCredentials(void)
{
    static const WCHAR Stars[] = L"****************";
    RASCREDENTIALSW Row = {sizeof(Row)};
    RASDIALPARAMSW Dial = {sizeof(Dial)};
    BOOL Password = 7;

    ok_int(Make(L"Login", VS_SstpOnly, RASEO_RequireMsCHAP2 | RASEO_RequireEncryptedPw, 0, ET_Optional), ERROR_SUCCESS);
    lstrcpyW(Dial.szEntryName, L"Login");
    ok_int(RasGetEntryDialParamsW(Book, &Dial, &Password), ERROR_SUCCESS);
    ok_int(Password, FALSE);

    Row.dwMask = RASCM_UserName | RASCM_Password | RASCM_Domain;
    lstrcpyW(Row.szUserName, L"vpnuser");
    lstrcpyW(Row.szPassword, L"vpnpass");
    ok_int(RasSetCredentialsW(Book, L"Login", &Row, FALSE), ERROR_SUCCESS);
    memset(&Row, 0, sizeof(Row));
    Row.dwSize = sizeof(Row);
    Row.dwMask = RASCM_UserName | RASCM_Password | RASCM_Domain;
    ok_int(RasGetCredentialsW(Book, L"Login", &Row), ERROR_SUCCESS);
    ok_hex(Row.dwMask, 0x80000007);
    ok_wstr(Row.szUserName, L"vpnuser");
    ok_wstr(Row.szPassword, Stars);
    ok_int(RasGetEntryDialParamsW(Book, &Dial, &Password), ERROR_SUCCESS);
    ok_int(Password, TRUE);
    ok_wstr(Dial.szUserName, L"vpnuser");
    ok_wstr(Dial.szPassword, Stars);

    Row.dwMask = RASCM_UserName | RASCM_Password | RASCM_Domain;
    ok_int(RasSetCredentialsW(Book, L"Login", &Row, TRUE), ERROR_SUCCESS);
    Row.dwMask = RASCM_UserName | RASCM_Password | RASCM_Domain;
    ok_int(RasGetCredentialsW(Book, L"Login", &Row), ERROR_SUCCESS);
    ok_hex(Row.dwMask, 0);
    ok_wstr(Row.szUserName, L"");
    ok_int(RasDeleteEntryW(Book, L"Login"), ERROR_SUCCESS);
}

static
void
TestErrorTexts(void)
{
    static const USHORT Missing[] =
    {
        605, 607, 611, 613, 614, 620, 626, 634, 637, 639, 640, 641, 642, 643, 644, 650, 674, 675, 681, 682, 683, 684,
        685, 686, 687, 688, 689, 690, 706, 712, 714, 715, 719, 724, 725, 727, 730, 743, 744, 745, 746, 747, 748, 750,
        751, 758, 759, 760, 761, 762, 763, 779, 781, 879, 880, 881, 882, 883, 884, 885, 886, 887, 888, 889, 890, 891,
        892, 893, 894, 895, 896, 897, 898, 899, 947, 957, 958, 959, 960, 961, 962, 963, 964, 965, 966, 967, 968, 969,
        970, 971, 972, 973, 974, 975, 976, 977, 978, 979, 980, 981, 982, 983, 984, 985, 986, 987, 988, 989, 990, 991,
        992, 993, 994, 995, 996, 997, 998, 999
    };
    WCHAR Text[600];
    DWORD Error, Got, Next = 0;

    ok_int(RasGetErrorStringW(ERROR_AUTHENTICATION_FAILURE, Text, 10), ERROR_INSUFFICIENT_BUFFER);
    ok_int(RasGetErrorStringW(599, Text, ARRAYSIZE(Text)), ERROR_INVALID_PARAMETER);
    for (Error = 600; Error < 1000; Error++)
    {
        Got = RasGetErrorStringW(Error, Text, ARRAYSIZE(Text));
        if (Next < ARRAYSIZE(Missing) && Missing[Next] == Error)
        {
            Next++;
            ok(Got != ERROR_SUCCESS, "%lu has the text '%S'\n", Error, Text);
        }
        else
        {
            ok(Got == ERROR_SUCCESS && Text[0], "No text for %lu\n", Error);
        }
    }
}

START_TEST(Phonebook)
{
    WCHAR Folder[MAX_PATH];

    TestSizes();
    TestDevices();
    TestDefaults();
    TestNames();
    GetTempPathW(ARRAYSIZE(Folder), Folder);
    GetTempFileNameW(Folder, L"ras", 0, Book);
    DeleteFileW(Book);
    lstrcatW(Book, L".pbk");
    TestEntries();
    TestCredentials();
    TestErrorTexts();
    DeleteFileW(Book);
}
