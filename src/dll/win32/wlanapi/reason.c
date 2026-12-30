/*
 * PROJECT:     LiberNT WLAN API
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Texts of the wireless reason codes
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#define WIN32_NO_STATUS
#define _INC_WINDOWS
#define COM_NO_WINDOWS_H
#include <stdarg.h>
#include <windef.h>
#include <winbase.h>
#include <wlansvc_c.h>
#include "wlanapi_local.h"

#define ONEX_REASON_FIRST 0x50000
#define ONEX_REASON_LAST  0x5FFFF

static const struct
{
    DWORD Code;
    LPCWSTR Text;
} ReasonTexts[] =
{
    { 0x00000, L"The operation succeeded." },
    { 0x10001, L"The operation failed for an unknown reason." },
    { 0x20001, L"This wireless network cannot be used with this computer." },
    { 0x20002, L"The profile does not suit this wireless network." },
    { 0x28001, L"The profile does not allow automatic connections." },
    { 0x28002, L"The wireless network is not in range." },
    { 0x28003, L"Group policy blocks this wireless network." },
    { 0x28004, L"You blocked this wireless network." },
    { 0x28005, L"This type of wireless network is not allowed." },
    { 0x28006, L"An earlier attempt to connect to this network failed." },
    { 0x28007, L"The network is on the list of blocked networks." },
    { 0x28008, L"The list of network names is too long." },
    { 0x28009, L"The request to connect failed." },
    { 0x2800A, L"The request to scan failed." },
    { 0x2800B, L"The network is not available." },
    { 0x2800C, L"The profile was changed or deleted." },
    { 0x2800D, L"The network key does not match." },
    { 0x2800E, L"The user did not answer in time." },
    { 0x2800F, L"This client may not use a hosted network profile." },
    { 0x28010, L"Hosted network profiles are not allowed." },
    { 0x30001, L"Windows does not support the security settings of the profile." },
    { 0x30002, L"The network does not support the security settings of the profile." },
    { 0x30003, L"The network type of the profile and of the network differ." },
    { 0x30004, L"The radio type of the profile and of the network differ." },
    { 0x30005, L"The data rates of the profile and of the network differ." },
    { 0x38001, L"The user cancelled the operation." },
    { 0x38002, L"The adapter could not associate with the network." },
    { 0x38003, L"The network did not answer the association in time." },
    { 0x38004, L"Preparing the network security failed." },
    { 0x38005, L"The network security could not be started." },
    { 0x38006, L"The network security exchange failed." },
    { 0x38007, L"The network security exchange took too long." },
    { 0x38008, L"Moving to another access point failed." },
    { 0x38009, L"The network security failed while moving to another access point." },
    { 0x3800A, L"The security of the ad hoc network failed." },
    { 0x3800B, L"The network adapter driver disconnected." },
    { 0x3800C, L"The network adapter driver could not do the operation." },
    { 0x3800D, L"The service of the adapter manufacturer is not available." },
    { 0x3800E, L"The service of the adapter manufacturer does not answer." },
    { 0x3800F, L"Disconnecting took too long." },
    { 0x38010, L"An internal error stopped the operation." },
    { 0x38011, L"The request for user input was not answered in time." },
    { 0x38012, L"The network security failed too many times." },
    { 0x38013, L"The access point could not be started." },
    { 0x38014, L"No access point of this network is visible." },
    { 0x40001, L"The key index is not valid." },
    { 0x40002, L"A shared key is needed and the profile has none." },
    { 0x40003, L"The key has a wrong length." },
    { 0x40004, L"The shared key has a wrong length." },
    { 0x40005, L"The profile names no authentication and encryption." },
    { 0x40006, L"The profile names too many kinds of authentication and encryption." },
    { 0x40007, L"The profile names the same authentication and encryption twice." },
    { 0x40008, L"The raw data of the profile is not valid." },
    { 0x40009, L"This authentication and encryption do not go together." },
    { 0x4000A, L"This authentication needs 802.1X, which the profile turns off." },
    { 0x4000B, L"This authentication does not use 802.1X, which the profile turns on." },
    { 0x4000C, L"The key cache mode is not valid." },
    { 0x4000D, L"The key cache size is not valid." },
    { 0x4000E, L"The key cache lifetime is not valid." },
    { 0x4000F, L"The preauthentication mode is not valid." },
    { 0x40010, L"The preauthentication limit is not valid." },
    { 0x40011, L"Preauthentication needs the key cache." },
    { 0x40012, L"The network does not support the needed security." },
    { 0x40013, L"The network adapter does not support the needed security." },
    { 0x40014, L"The profile does not support the needed security." },
    { 0x40015, L"The network does not announce its security." },
    { 0x40016, L"The passphrase has a character that is not allowed." },
    { 0x40017, L"The key has a character that is not allowed." },
    { 0x40018, L"The type of the key does not suit the authentication." },
    { 0x40019, L"The network mixes secured and open access points." },
    { 0x4001A, L"The authentication time limits are not valid." },
    { 0x4001B, L"The group key interval is not valid." },
    { 0x4001C, L"The network is changing its security and cannot be used yet." },
    { 0x4001D, L"The key has a character that cannot be converted." },
    { 0x4001E, L"The network does not support the authentication of the profile." },
    { 0x4001F, L"The network does not support the encryption of the profile." },
    { 0x40020, L"The safe mode setting of the profile is not valid." },
    { 0x40021, L"The network adapter does not support the safe mode of the profile." },
    { 0x40022, L"The network does not support the safe mode of the profile." },
    { 0x40023, L"The authentication of the profile is not supported." },
    { 0x40024, L"The encryption of the profile is not supported." },
    { 0x48001, L"The request for user input could not be made." },
    { 0x48002, L"The network did not start 802.1X in time." },
    { 0x48003, L"The network did not finish 802.1X in time." },
    { 0x48004, L"The network did not start the key exchange in time." },
    { 0x48005, L"The network did not finish the key exchange in time." },
    { 0x48006, L"Message 3 of the key exchange has no key data." },
    { 0x48007, L"Message 3 of the key exchange has no security element." },
    { 0x48008, L"Message 3 of the key exchange has no group key." },
    { 0x48009, L"The security capabilities in the key exchange differ from the announced ones." },
    { 0x4800A, L"The security element in the key exchange differs from the announced one." },
    { 0x4800B, L"There is no pairwise key." },
    { 0x4800C, L"The group key message has no key data." },
    { 0x4800D, L"The group key message has no group key." },
    { 0x4800E, L"The access point reset its security." },
    { 0x4800F, L"There is no 802.1X authenticator." },
    { 0x48010, L"The network adapter could not set a key." },
    { 0x48011, L"The network security exchange was cancelled." },
    { 0x48012, L"The key has a wrong format." },
    { 0x48013, L"The network offers weaker security than before." },
    { 0x48014, L"The shared keys probably do not match." },
    { 0x48015, L"The connection was refused on purpose." },
    { 0x48016, L"Message 3 of the key exchange has too many security elements." },
    { 0x48017, L"Message 2 of the key exchange has no key data." },
    { 0x48018, L"Message 2 of the key exchange has no security element." },
    { 0x48019, L"The network was set up with Windows Connect Now." },
    { 0x4FFFF, L"The network security failed." },
    { 0x50001, L"802.1X could not find out who the user is." },
    { 0x50002, L"802.1X found no identity for the network." },
    { 0x50003, L"802.1X needs user input, which is turned off." },
    { 0x50004, L"802.1X could not ask the user." },
    { 0x50005, L"The server refused the sign-in." },
    { 0x50006, L"The 802.1X authenticator is gone." },
    { 0x50007, L"The server did not answer the identity." },
    { 0x50008, L"The version of the 802.1X profile is not supported." },
    { 0x50009, L"The 802.1X profile has a wrong length." },
    { 0x5000A, L"The EAP type of the 802.1X profile is not allowed." },
    { 0x5000B, L"The EAP type or flags of the 802.1X profile are not valid." },
    { 0x5000C, L"The flags of the 802.1X profile are not valid." },
    { 0x5000D, L"A time limit of the 802.1X profile is not valid." },
    { 0x5000E, L"The supplicant mode of the 802.1X profile is not valid." },
    { 0x5000F, L"The sign-in mode of the 802.1X profile is not valid." },
    { 0x50010, L"The EAP settings of the 802.1X profile are not valid." },
    { 0x50011, L"The user cancelled the sign-in." },
    { 0x50012, L"The saved credentials of the 802.1X profile are not valid." },
    { 0x50013, L"The saved credentials of the 802.1X profile have expired." },
    { 0x50014, L"802.1X may not ask the user for input." },
    { 0x80001, L"The profile does not follow the schema." },
    { 0x80002, L"The profile element is missing." },
    { 0x80003, L"The name of the profile is not valid." },
    { 0x80004, L"The type of the profile is not valid." },
    { 0x80005, L"The radio type of the profile is not valid." },
    { 0x80006, L"The security settings of the profile are missing." },
    { 0x80007, L"The manufacturer security settings are not supported." },
    { 0x80008, L"The manufacturer identifiers of the profile and the adapter differ." },
    { 0x80009, L"The manufacturer identifier of the profile is missing." },
    { 0x8000A, L"The manufacturer settings of the profile are missing." },
    { 0x8000B, L"The profile has both standard and manufacturer security settings." },
    { 0x8000C, L"The profile has no security settings." },
    { 0x8000D, L"The network type of the profile is not valid." },
    { 0x8000E, L"An ad hoc profile must connect manually." },
    { 0x8000F, L"An ad hoc network cannot be hidden." },
    { 0x80010, L"An ad hoc profile cannot switch networks automatically." },
    { 0x80011, L"A manual profile cannot switch networks automatically." },
    { 0x80012, L"The manufacturer security settings of the profile lack 802.1X." },
    { 0x80013, L"The network name in the profile is not valid." },
    { 0x80014, L"The profile has too many network names." },
    { 0x80015, L"The manufacturer connection settings are not supported." },
    { 0x80016, L"The number of clients of the hosted network is not valid." },
    { 0x80017, L"The channel of the profile is not valid." },
    { 0x80018, L"The adapter does not support this mode of operation." },
    { 0x80019, L"An automatic hosted network profile is not allowed." },
    { 0x8001A, L"Automatic connections are not allowed for this profile." },
};

DWORD
WINAPI
WlanReasonCodeToString(IN DWORD dwReasonCode,
                       IN DWORD dwBufferSize,
                       IN PWCHAR pStringBuffer,
                       PVOID pReserved)
{
    DWORD i;

    if ((pReserved != NULL) || (pStringBuffer == NULL) || (dwBufferSize == 0))
        return ERROR_INVALID_PARAMETER;

    for (i = 0; i < ARRAYSIZE(ReasonTexts); i++)
    {
        if (ReasonTexts[i].Code != dwReasonCode)
            continue;
        lstrcpynW(pStringBuffer, ReasonTexts[i].Text, dwBufferSize);
        return ERROR_SUCCESS;
    }

    /* Windows accepts the whole 802.1X range and leaves the buffer alone where it has no text */
    if (dwReasonCode >= ONEX_REASON_FIRST && dwReasonCode <= ONEX_REASON_LAST)
        return ERROR_SUCCESS;
    return ERROR_INVALID_PARAMETER;
}
