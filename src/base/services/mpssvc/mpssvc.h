/*
 * PROJECT:     LiberNT Windows Firewall service
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Parts of the firewall service outside the policy translation
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#pragma once

#include "mpssvc_policy.h"

#define MPS_RULES_KEY L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules"
#define MPS_PROMPT_ARGUMENT L"/prompt"

typedef struct _MPS_POLICY
{
    UINT32 Profiles;
    MPS_SETTINGS Settings;
} MPS_POLICY;

/* NULL when the filter engine cannot tell about new listeners */
HANDLE
MpsWatchListeners(
    _In_ HANDLE Event);

VOID
MpsHandleListeners(
    _In_ HANDLE Device,
    _In_ const MPS_POLICY *Policy,
    _In_ HANDLE StopEvent);

/* Runs in the session of the user, returns MPS_PROMPT_ALLOWED when the program may be reached */
int
MpsPrompt(
    _In_ PCWSTR Path);

#define MPS_PROMPT_ALLOWED 1001
