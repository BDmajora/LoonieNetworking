/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     What the protocol files of the Remote Access Connection Manager need from Windows
 * COPYRIGHT:   Copyright 2026 LiberNT
 */
#ifndef HOST_RASMAN_H
#define HOST_RASMAN_H
#include <assert.h>
#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASSERT assert
#define NTAPI
#define VOID void
#define _In_
#define _Out_
#define _Inout_
#define _In_opt_
#define _Out_opt_
#define _In_reads_(x)
#define _Out_writes_(x)
#define _In_reads_bytes_(x)
#define _Out_writes_bytes_(x)
#define _Inout_updates_(x)
#define TRUE 1
#define FALSE 0
#define NO_ERROR 0
#define CP_ACP 0
#define CP_UTF8 65001
#define ARRAYSIZE(a) (sizeof(a) / sizeof((a)[0]))
#define min(a, b) ((a) < (b) ? (a) : (b))
#define max(a, b) ((a) > (b) ? (a) : (b))
typedef uint32_t ULONG, ULONG32, *PULONG, DWORD, UINT;
typedef int32_t LONG, INT;
typedef uint16_t USHORT, WCHAR;
typedef uint64_t ULONGLONG, ULONG64;
typedef unsigned char UCHAR, BOOLEAN, *PUCHAR, *PBOOLEAN, BYTE;
typedef char CHAR, *PCHAR;
typedef const char *PCSTR;
typedef void *PVOID;
#define RtlCopyMemory memcpy
#define RtlMoveMemory memmove
#define RtlZeroMemory(p, n) memset(p, 0, n)
#define RtlFillMemory(p, n, v) memset(p, v, n)
#define SecureZeroMemory(p, n) memset(p, 0, n)
#define wcslen HostWcslen
static inline size_t HostWcslen(const WCHAR *s) { size_t n = 0; while (s[n]) n++; return n; }
static inline int WideCharToMultiByte(UINT Page, DWORD Flags, const WCHAR *Wide, int Count, char *Text, int Size, const char *Default, void *Used)
{
    int i;
    (void)Page; (void)Flags; (void)Count; (void)Default; (void)Used;
    for (i = 0; i < Size && Wide[i]; i++)
        Text[i] = (char)Wide[i];
    assert(i < Size);
    Text[i] = 0;
    return i + 1;
}
#include "ras_errors.h"
#define MAXUSHORT 0xFFFF
#define IKE_MESSAGES_ONLY
#include "ppp.h"
#include "ipsec.h"
#endif
