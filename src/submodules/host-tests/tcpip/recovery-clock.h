/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     The microsecond clock the TCP recovery test sets by hand
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

extern unsigned int TestClock;
/* No two readings are equal, as on a real machine */
#define TCP_CLOCK_US() (TestClock++)
