/*	$OpenBSD: dhclient.c,v 1.62 2004/12/05 18:35:51 deraadt Exp $	*/

/*
 * Copyright 2004 Henning Brauer <henning@openbsd.org>
 * Copyright (c) 1995, 1996, 1997, 1998, 1999
 * The Internet Software Consortium.    All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of The Internet Software Consortium nor the names
 *    of its contributors may be used to endorse or promote products derived
 *    from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE INTERNET SOFTWARE CONSORTIUM AND
 * CONTRIBUTORS ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED.  IN NO EVENT SHALL THE INTERNET SOFTWARE CONSORTIUM OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF
 * USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
 * ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT
 * OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 * This software has been written for the Internet Software Consortium
 * by Ted Lemon <mellon@fugue.com> in cooperation with Vixie
 * Enterprises.  To learn more about the Internet Software Consortium,
 * see ``http://www.vix.com/isc''.  To learn more about Vixie
 * Enterprises, see ``http://www.vix.com''.
 *
 * This client was substantially modified and enhanced by Elliot Poger
 * for use on Linux while he was working on the MosquitoNet project at
 * Stanford.
 *
 * The current version owes much to Elliot's Linux enhancements, but
 * was substantially reorganized and partially rewritten by Ted Lemon
 * so as to use the same networking framework that the Internet Software
 * Consortium DHCP server uses.   Much system-specific configuration code
 * was moved into a shell script so that as support for more operating
 * systems is added, it will not be necessary to port and maintain
 * system-specific configuration code to these operating systems - instead,
 * the shell script can invoke the native tools to accomplish the same
 * purpose.
 */

#include <rosdhcp.h>

#include <ndk/iofuncs.h>
#include <ndk/obfuncs.h>
#include <netioapi.h>
#include <tcpioctl.h>
#include <tcpip_undoc.h>

#define	PERIOD 0x2e
#define	hyphenchar(c) ((c) == 0x2d)
#define	bslashchar(c) ((c) == 0x5c)
#define	periodchar(c) ((c) == PERIOD)
#define	asterchar(c) ((c) == 0x2a)
#define	alphachar(c) (((c) >= 0x41 && (c) <= 0x5a) || \
	    ((c) >= 0x61 && (c) <= 0x7a))
#define	digitchar(c) ((c) >= 0x30 && (c) <= 0x39)

#define	borderchar(c) (alphachar(c) || digitchar(c))
#define	middlechar(c) (borderchar(c) || hyphenchar(c))
#define	domainchar(c) ((c) > 0x20 && (c) < 0x7f)

unsigned long debug_trace_level = 0; /* DEBUG_ULTRA */

char *path_dhclient_conf = _PATH_DHCLIENT_CONF;
char *path_dhclient_db = NULL;

int log_perror = 1;
int privfd;
//int nullfd = -1;

struct iaddr iaddr_broadcast = { 4, { 255, 255, 255, 255 } };
struct in_addr inaddr_any;
struct sockaddr_in sockaddr_broadcast;

/*
 * ASSERT_STATE() does nothing now; it used to be
 * assert (state_is == state_shouldbe).
 */
#define ASSERT_STATE(state_is, state_shouldbe) {}

#define TIME_MAX 2147483647

int		log_priority;
int		no_daemon;
int		unknown_ok = 1;
int		routefd;

void		 usage(void);
int		 check_option(struct client_lease *l, int option);
int		 ipv4addrs(char * buf);
int		 res_hnok(const char *dn);
char		*option_as_string(unsigned int code, unsigned char *data, int len);
int		 fork_privchld(int, int);
static void      lease_check(void *ipp);
static BOOL      lease_applied(struct interface_info *ip);
static void      drop_expired_address(struct interface_info *ip);
static void      apipa_check(void *ipp);
static void      apipa_watch(void *ipp);

#define	ADVANCE(x, n) (x += ROUNDUP((n)->sa_len))

time_t	scripttime;


int
init_client(void)
{
    ApiInit();
    AdapterInit();

    tzset();

    memset(&sockaddr_broadcast, 0, sizeof(sockaddr_broadcast));
    sockaddr_broadcast.sin_family = AF_INET;
    sockaddr_broadcast.sin_port = htons(REMOTE_PORT);
    sockaddr_broadcast.sin_addr.s_addr = INADDR_BROADCAST;
    inaddr_any.s_addr = INADDR_ANY;
    bootp_packet_handler = do_packet;

    return 1; // TRUE
}

void
stop_client(void)
{
    // AdapterStop();
    // ApiFree();
    /* FIXME: Close pipe and kill pipe thread */
}

static time_t
lease_deadline(time_t start, u_int32_t seconds)
{
	if (seconds == DHCP_LEASE_INFINITE || seconds >= TIME_MAX - start)
		return TIME_MAX;
	return start + seconds;
}

/*
 * Individual States:
 *
 * Each routine is called from the dhclient_state_machine() in one of
 * these conditions:
 * -> entering INIT state
 * -> recvpacket_flag == 0: timeout in this state
 * -> otherwise: received a packet in this state
 *
 * Return conditions as handled by dhclient_state_machine():
 * Returns 1, sendpacket_flag = 1: send packet, reset timer.
 * Returns 1, sendpacket_flag = 0: just reset the timer (wait for a milestone).
 * Returns 0: finish the nap which was interrupted for no good reason.
 *
 * Several per-interface variables are used to keep track of the process:
 *   active_lease: the lease that is being used on the interface
 *                 (null pointer if not configured yet).
 *   offered_leases: leases corresponding to DHCPOFFER messages that have
 *                   been sent to us by DHCP servers.
 *   acked_leases: leases corresponding to DHCPACK messages that have been
 *                 sent to us by DHCP servers.
 *   sendpacket: DHCP packet we're trying to send.
 *   destination: IP address to send sendpacket to
 * In addition, there are several relevant per-lease variables.
 *   T1_expiry, T2_expiry, lease_expiry: lease milestones
 * In the active lease, these control the process of renewing the lease;
 * In leases on the acked_leases list, this simply determines when we
 * can no longer legitimately use the lease.
 */

void
state_reboot(void *ipp)
{
	struct interface_info *ip = ipp;

	ip->client->discover_cycle = 0;

	/* If we don't remember an active lease, go straight to INIT. */
	if (!ip->client->active || ip->client->active->is_bootp) {
		state_init(ip);
		return;
	}

	drop_expired_address(ip);
	if (!lease_applied(ip))
		add_timeout_ms(GetTickCount64() + 500, apipa_watch, ip);

	/* We are in the rebooting state. */
	ip->client->state = S_REBOOTING;

	/* make_request doesn't initialize xid because it normally comes
	   from the DHCPDISCOVER, but we haven't sent a DHCPDISCOVER,
	   so pick an xid now. */
	ip->client->xid = dhcp_random();

	/* Make a DHCPREQUEST packet, and set appropriate per-interface
	   flags. */
	make_request(ip, ip->client->active);
	ip->client->destination = iaddr_broadcast;
	ip->client->first_sending = GetMonotonicTime();
	ip->client->request_sends = 0;

	/* Zap the medium list... */
	ip->client->medium = NULL;

	/* Send out the first DHCPREQUEST packet. */
	send_request(ip);
}

void
state_stop(void *ipp)
{
	struct interface_info *ip = ipp;

	cancel_timeout(send_discover, ip);
	cancel_timeout(discover_panic, ip);
	cancel_timeout(send_request, ip);
	cancel_timeout(state_selecting, ip);
	cancel_timeout(state_bound, ip);
	cancel_timeout(apipa_check, ip);
	cancel_timeout(apipa_watch, ip);
	cancel_timeout(lease_check, ip);
	cancel_timeout(state_init, ip);
	if (AdapterFindInfo(ip))
		AdapterFindInfo(ip)->ApipaWaitStart = 0;
}

/*
 * Called when a lease has completely expired and we've
 * been unable to renew it.
 */
void
state_init(void *ipp)
{
	struct interface_info *ip = ipp;

	ASSERT_STATE(state, S_INIT);

	while (ip->client->offered_leases) {
		struct client_lease *next = ip->client->offered_leases->next;

		free_client_lease(ip->client->offered_leases);
		ip->client->offered_leases = next;
	}

	/* Make a DHCPDISCOVER packet, and set appropriate per-interface
	   flags. */
	make_discover(ip, ip->client->active);
	ip->client->xid = ip->client->packet.xid;
	ip->client->destination = iaddr_broadcast;
	ip->client->state = S_SELECTING;
	ip->client->first_sending = GetMonotonicTime();
	ip->client->interval = 0;
	add_timeout(ip->client->first_sending + ip->client->config->timeout + 1,
	    discover_panic, ip);

	add_timeout_ms(GetTickCount64() + 500, apipa_watch, ip);

	/* Add an immediate timeout to cause the first DHCPDISCOVER packet
	   to go out. */
	send_discover(ip);
}

void
state_release(void *ipp)
{
	struct interface_info *ip = ipp;

	ASSERT_STATE(state, S_BOUND);

	if (!ip->client->active || !lease_applied(ip)) {
		if (ip->client->active)
			free_client_lease(ip->client->active);
		ip->client->active = NULL;
		state_stop(ip);
		ip->client->state = S_RELEASED;
		return;
	}

	if (ip->client->active->options[DHO_DHCP_SERVER_IDENTIFIER].len == 4) {
		memcpy(ip->client->destination.iabuf,
		    ip->client->active->options[DHO_DHCP_SERVER_IDENTIFIER].data, 4);
		ip->client->destination.len = 4;
	} else
		ip->client->destination = iaddr_broadcast;

	/* Make a DHCPRELEASE packet, and set appropriate per-interface
	   flags. */
	ip->client->xid = dhcp_random();
	make_release(ip, ip->client->active);
	send_release(ip);

	state_stop(ip);
	ip->client->state = S_RELEASED;
	unbind_lease(ip);
}

/*
 * state_selecting is called when one or more DHCPOFFER packets
 * have been received and a configurable period of time has passed.
 */
void
state_selecting(void *ipp)
{
	struct interface_info *ip = ipp;
	struct client_lease *lp, *next, *picked;
        time_t cur_time;

	ASSERT_STATE(state, S_SELECTING);

        cur_time = GetMonotonicTime();

	/* Cancel state_selecting and send_discover timeouts, since either
	   one could have got us here. */
	cancel_timeout(state_selecting, ip);
	cancel_timeout(send_discover, ip);

	/* The offer of the address we asked for comes first */
	picked = ip->client->offered_leases;
	ip->client->offered_leases = NULL;

	/* If we just tossed all the leases we were offered, go back
	   to square one. */
	if (!picked) {
		ip->client->discover_cycle = 0;
		ip->client->state = S_INIT;
		state_init(ip);
		return;
	}

	for (lp = picked->next; lp; lp = next) {
		next = lp->next;
		free_client_lease(lp);
	}
	picked->next = NULL;

	/* Go to the REQUESTING state. */
	ip->client->destination = iaddr_broadcast;
	ip->client->state = S_REQUESTING;
	ip->client->first_sending = cur_time;
	ip->client->interval = 0;
	ip->client->request_sends = 0;

	/* Make a DHCPREQUEST packet from the lease we picked. */
	make_request(ip, picked);
	ip->client->xid = ip->client->packet.xid;

	/* Toss the lease we picked - we'll get it back in a DHCPACK. */
	free_client_lease(picked);

	/* Add an immediate timeout to send the first DHCPREQUEST packet. */
	send_request(ip);
}

/* state_requesting is called when we receive a DHCPACK message after
   having sent out one or more DHCPREQUEST packets. */

void
dhcpack(struct packet *packet)
{
	struct interface_info *ip = packet->interface;
	struct client_lease *lease;
	struct iaddr *requested;
	DHCP_LEASE_TIMES times = { 0 };
        time_t cur_time;

        cur_time = GetMonotonicTime();

	/* If we're not receptive to an offer right now, or if the offer
	   has an unrecognizable transaction id, then just drop it. */
	if (packet->interface->client->xid != packet->raw->xid ||
	    (packet->interface->hw_address.hlen != packet->raw->hlen) ||
	    (memcmp(packet->interface->hw_address.haddr,
	    packet->raw->chaddr, packet->raw->hlen)))
		return;

	if (ip->client->state != S_REBOOTING &&
	    ip->client->state != S_REQUESTING &&
	    ip->client->state != S_RENEWING &&
	    ip->client->state != S_REBINDING)
		return;

	/* Windows 11 ignores a DHCPACK for another address than the one it asked for */
	requested = ip->client->state == S_REBOOTING || ip->client->state == S_REQUESTING ?
	    &ip->client->requested_address : &ip->client->active->address;
	if (requested->len != sizeof(packet->raw->yiaddr) ||
	    memcmp(requested->iabuf, &packet->raw->yiaddr, sizeof(packet->raw->yiaddr))) {
		/* A lease being renewed is lost with it, and the search starts 6 s later */
		if (ip->client->state == S_RENEWING || ip->client->state == S_REBINDING) {
			cancel_timeout(send_request, ip);
			cancel_timeout(lease_check, ip);
			unbind_lease(ip);
			ip->client->discover_cycle = 0;
			ip->client->state = S_INIT;
			add_timeout_ms(GetTickCount64() + DHCP_EXPIRED_WAIT_MS, state_init, ip);
			ApiSignalLeaseChange();
		}
		return;
	}

	note("DHCPACK from %s", piaddr(packet->client_addr));

	lease = packet_to_lease(packet);
	if (!lease) {
		note("packet_to_lease failed.");
		return;
	}

	ip->client->new = lease;

	/* Stop resending DHCPREQUEST. */
	cancel_timeout(send_request, ip);

	if (lease->options[DHO_DHCP_LEASE_TIME].len == 4)
		times.Lease = getULong(lease->options[DHO_DHCP_LEASE_TIME].data);
	if (lease->options[DHO_DHCP_RENEWAL_TIME].len == 4)
		times.Renewal = getULong(lease->options[DHO_DHCP_RENEWAL_TIME].data);
	if (lease->options[DHO_DHCP_REBINDING_TIME].len == 4)
		times.Rebind = getULong(lease->options[DHO_DHCP_REBINDING_TIME].data);
	dhcp_lease_times(&times);

	lease->lease = times.Lease;
	lease->obtained = cur_time;
	lease->expiry = lease_deadline(cur_time, times.Lease);
	lease->renewal = lease_deadline(cur_time, times.Renewal);
	lease->rebind = lease_deadline(cur_time, times.Rebind);

	bind_lease(ip);
}

void set_name_servers( PDHCP_ADAPTER Adapter, struct client_lease *new_lease ) {
    CHAR Buffer[200] = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\";
    HKEY RegKey;

    strcat(Buffer, Adapter->DhclientInfo.name);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, Buffer, 0, KEY_WRITE, &RegKey ) != ERROR_SUCCESS)
        return;


    if( new_lease->options[DHO_DOMAIN_NAME_SERVERS].len >= (int)sizeof(ULONG) ) {

        struct iaddr nameserver;
        char *nsbuf;
        int i, addrs =
            new_lease->options[DHO_DOMAIN_NAME_SERVERS].len / sizeof(ULONG);

        nsbuf = malloc( addrs * sizeof(IP_ADDRESS_STRING) );

        if( nsbuf) {
            nsbuf[0] = 0;
            for( i = 0; i < addrs; i++ ) {
                nameserver.len = sizeof(ULONG);
                memcpy( nameserver.iabuf,
                        new_lease->options[DHO_DOMAIN_NAME_SERVERS].data +
                        (i * sizeof(ULONG)), sizeof(ULONG) );
                strcat( nsbuf, piaddr(nameserver) );
                if( i != addrs-1 ) strcat( nsbuf, " " );
            }

            DH_DbgPrint(MID_TRACE,("Setting DhcpNameserver: %s\n", nsbuf));

            RegSetValueExA( RegKey, "DhcpNameServer", 0, REG_SZ,
                           (LPBYTE)nsbuf, strlen(nsbuf) + 1 );
            free( nsbuf );
        }

    } else {
            RegDeleteValueW( RegKey, L"DhcpNameServer" );
    }

    RegCloseKey( RegKey );

}

void
unset_name_servers(
    PDHCP_ADAPTER Adapter)
{
    CHAR Buffer[200] = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\";
    HKEY RegKey;

    strcat(Buffer, Adapter->DhclientInfo.name);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, Buffer, 0, KEY_WRITE, &RegKey ) != ERROR_SUCCESS)
        return;

    RegDeleteValueW( RegKey, L"DhcpNameServer" );

    RegCloseKey( RegKey );
}


void
set_domain(PDHCP_ADAPTER Adapter,
           struct client_lease *new_lease)
{
    CHAR SearchList[DHCP_MAX_SEARCH_LIST];
    CHAR Buffer1[MAX_PATH] = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\";
    CHAR Buffer2[MAX_PATH] = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";
    HKEY RegKey1, RegKey2;

    strcat(Buffer1, Adapter->DhclientInfo.name);

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, Buffer1, 0, KEY_WRITE, &RegKey1 ) != ERROR_SUCCESS)
    {
        return;
    }

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, Buffer2, 0, KEY_WRITE, &RegKey2 ) != ERROR_SUCCESS)
    {
        RegCloseKey(RegKey1);
        return;
    }

    if (new_lease->options[DHO_DOMAIN_NAME].len)
    {
        DH_DbgPrint(MID_TRACE, ("Setting DhcpDomain: %s\n", new_lease->options[DHO_DOMAIN_NAME].data));

        RegSetValueExA(RegKey1,
                       "DhcpDomain",
                       0,
                       REG_SZ,
                       (LPBYTE)new_lease->options[DHO_DOMAIN_NAME].data,
                       new_lease->options[DHO_DOMAIN_NAME].len + 1);

        RegSetValueExA(RegKey2,
                       "DhcpDomain",
                       0,
                       REG_SZ,
                       (LPBYTE)new_lease->options[DHO_DOMAIN_NAME].data,
                       new_lease->options[DHO_DOMAIN_NAME].len + 1);
    }
    else
    {
        RegDeleteValueW(RegKey1, L"DhcpDomain");
        RegDeleteValueW(RegKey2, L"DhcpDomain");
    }

    if (dhcp_search_list(new_lease->options[DHO_DOMAIN_SEARCH].data, new_lease->options[DHO_DOMAIN_SEARCH].len,
                         SearchList, sizeof(SearchList)))
        RegSetValueExA(RegKey1, "DhcpDomainSearchList", 0, REG_SZ, (LPBYTE)SearchList, strlen(SearchList) + 1);
    else
        RegDeleteValueW(RegKey1, L"DhcpDomainSearchList");

    RegCloseKey(RegKey1);
    RegCloseKey(RegKey2);

}

void
unset_domain(
    PDHCP_ADAPTER Adapter)
{
    CHAR Buffer1[MAX_PATH] = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\";
    CHAR Buffer2[MAX_PATH] = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";
    HKEY RegKey1, RegKey2;

    strcat(Buffer1, Adapter->DhclientInfo.name);

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, Buffer1, 0, KEY_WRITE, &RegKey1 ) != ERROR_SUCCESS)
    {
        return;
    }

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, Buffer2, 0, KEY_WRITE, &RegKey2 ) != ERROR_SUCCESS)
    {
        RegCloseKey(RegKey1);
        return;
    }

    RegDeleteValueW(RegKey1, L"DhcpDomain");
    RegDeleteValueW(RegKey1, L"DhcpDomainSearchList");
    RegDeleteValueW(RegKey2, L"DhcpDomain");

    RegCloseKey(RegKey1);
    RegCloseKey(RegKey2);
}

static BOOL
IsAddressApplied(
    DWORD IfIndex,
    ULONG Address,
    ULONG Mask)
{
    PMIB_IPADDRTABLE Table;
    ULONG Size = 0;
    DWORD i;
    BOOL Found = FALSE;

    if (GetIpAddrTable(NULL, &Size, FALSE) != ERROR_INSUFFICIENT_BUFFER)
        return FALSE;

    Table = HeapAlloc(GetProcessHeap(), 0, Size);
    if (!Table)
        return FALSE;

    if (GetIpAddrTable(Table, &Size, FALSE) == NO_ERROR)
    {
        for (i = 0; i < Table->dwNumEntries && !Found; i++)
        {
            Found = Table->table[i].dwIndex == IfIndex &&
                    Table->table[i].dwAddr == Address &&
                    Table->table[i].dwMask == Mask;
        }
    }

    HeapFree(GetProcessHeap(), 0, Table);
    return Found;
}


void
set_dhcp_router_discovery(PDHCP_ADAPTER Adapter, BOOLEAN Enable)
{
    UNICODE_STRING Name = RTL_CONSTANT_STRING(L"\\Device\\Ip");
    OBJECT_ATTRIBUTES Attributes;
    IO_STATUS_BLOCK Iosb;
    IP4_INTERFACE_INFO Info = { 0 };
    HANDLE File;

    InitializeObjectAttributes(&Attributes, &Name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (!NT_SUCCESS(NtOpenFile(&File, SYNCHRONIZE, &Attributes, &Iosb, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               FILE_SYNCHRONOUS_IO_NONALERT)))
        return;

    Info.Index = Adapter->IfMib.dwIndex;
    if (NT_SUCCESS(NtDeviceIoControlFile(File, NULL, NULL, NULL, &Iosb, IOCTL_IP_QUERY_INTERFACE,
                                         &Info, sizeof(Info), &Info, sizeof(Info))) &&
        Info.DhcpRouterDiscovery != Enable)
    {
        Info.DhcpRouterDiscovery = Enable;
        NtDeviceIoControlFile(File, NULL, NULL, NULL, &Iosb, IOCTL_IP_SET_INTERFACE,
                              &Info, sizeof(Info), NULL, 0);
    }
    NtClose(File);
}

static void
mark_dhcp_address(PDHCP_ADAPTER Adapter, ULONG Address)
{
    UNICODE_STRING Name = RTL_CONSTANT_STRING(L"\\Device\\Ip");
    OBJECT_ATTRIBUTES Attributes;
    IO_STATUS_BLOCK Iosb;
    IP4_ADDRESS_INFO Info = { 0 };
    HANDLE File;

    InitializeObjectAttributes(&Attributes, &Name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (!NT_SUCCESS(NtOpenFile(&File, SYNCHRONIZE, &Attributes, &Iosb, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               FILE_SYNCHRONOUS_IO_NONALERT)))
        return;

    Info.Index = Adapter->IfMib.dwIndex;
    Info.Address = Address;
    Info.Origin = IpPrefixOriginDhcp;
    NtDeviceIoControlFile(File, NULL, NULL, NULL, &Iosb, IOCTL_IP_SET_ADDRESS,
                          &Info, sizeof(Info), &Info, sizeof(Info));
    NtClose(File);
}

static NTSTATUS
set_route_lifetime(const MIB_IPFORWARDROW *Route, ULONG Lifetime)
{
    UNICODE_STRING Name = RTL_CONSTANT_STRING(L"\\Device\\Ip");
    OBJECT_ATTRIBUTES Attributes;
    IO_STATUS_BLOCK Iosb;
    IP4_ROUTE_INFO Info = { 0 };
    HANDLE File;
    NTSTATUS Status;

    InitializeObjectAttributes(&Attributes, &Name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    Status = NtOpenFile(&File, SYNCHRONIZE, &Attributes, &Iosb, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(Status))
        return Status;

    Info.Index = Route->dwForwardIfIndex;
    Info.Destination = Route->dwForwardDest;
    Info.Mask = Route->dwForwardMask;
    Info.NextHop = Route->dwForwardNextHop;
    Info.ValidLifetime = Lifetime;
    Status = NtDeviceIoControlFile(File, NULL, NULL, NULL, &Iosb, IOCTL_IP_SET_ROUTE, &Info, sizeof(Info), NULL, 0);
    NtClose(File);
    return Status;
}

static ULONGLONG
link_local_timeout(PDHCP_ADAPTER Adapter)
{
    MIB_IPINTERFACE_ROW Row = { 0 };

    Row.Family = AF_INET;
    Row.InterfaceIndex = Adapter->IfMib.dwIndex;
    if (GetIpInterfaceEntry(&Row) != NO_ERROR)
        return (ULONGLONG)DHCP_PANIC_TIMEOUT * 1000;
    return Row.LinkLocalAddressTimeout;
}

static void
autoconfig_value(const char *Path, BOOL *Enabled)
{
    DWORD Value, Size = sizeof(Value), Type;
    HKEY Key;

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, Path, 0, KEY_READ, &Key) != ERROR_SUCCESS)
        return;
    if (RegQueryValueExA(Key, "IPAutoconfigurationEnabled", NULL, &Type, (LPBYTE)&Value, &Size) == ERROR_SUCCESS &&
        Type == REG_DWORD)
        *Enabled = Value != 0;
    RegCloseKey(Key);
}

static BOOL
adapter_autoconfig_enabled(PDHCP_ADAPTER Adapter)
{
    CHAR Path[200] = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\";
    BOOL Enabled = TRUE;

    autoconfig_value("SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", &Enabled);
    if (strlen(Path) + strlen(Adapter->DhclientInfo.name) < sizeof(Path))
    {
        strcat(Path, Adapter->DhclientInfo.name);
        autoconfig_value(Path, &Enabled);
    }
    return Enabled;
}

static BOOL
adapter_ipv4_address_state(PDHCP_ADAPTER Adapter, ULONG Address, ULONG Exclude, NL_DAD_STATE *State)
{
    PMIB_UNICASTIPADDRESS_TABLE Table;
    BOOL Found = FALSE;
    ULONG i;

    if (GetUnicastIpAddressTable(AF_INET, &Table) != NO_ERROR)
        return FALSE;
    for (i = 0; i < Table->NumEntries && !Found; i++)
    {
        ULONG Current = Table->Table[i].Address.Ipv4.sin_addr.s_addr;

        if (Table->Table[i].InterfaceIndex != Adapter->IfMib.dwIndex || (Address && Current != Address) ||
            (Exclude && Current == Exclude))
            continue;
        Found = TRUE;
        if (State)
            *State = Table->Table[i].DadState;
    }
    FreeMibTable(Table);
    return Found;
}

static void
apipa_check(void *ipp)
{
    struct interface_info *ip = ipp;
    PDHCP_ADAPTER Adapter = AdapterFindInfo(ip);
    NL_DAD_STATE State;

    if (!Adapter || !Adapter->NteContext || !Adapter->ApipaAddress ||
        !adapter_ipv4_address_state(Adapter, Adapter->ApipaAddress, 0, &State))
        return;
    if (State == IpDadStateTentative)
    {
        add_timeout(GetMonotonicTime() + 1, apipa_check, ip);
        return;
    }
    if (State != IpDadStateDuplicate || Adapter->ApipaAttempt >= 9)
        return;

    DeleteIPAddress(Adapter->NteContext);
    Adapter->NteContext = 0;
    Adapter->ApipaAddress = 0;
    Adapter->ApipaAttempt++;
    Adapter->ApipaDue = TRUE;
    state_panic(ip);
    Adapter->ApipaDue = FALSE;
}

static void
apipa_watch(void *ipp)
{
    struct interface_info *ip = ipp;
    PDHCP_ADAPTER Adapter = AdapterFindInfo(ip);
    ULONGLONG cur_time = GetTickCount64(), next = cur_time + 500, deadline;
    BOOL Other;

    if (!Adapter || (Adapter->NteContext && !Adapter->ApipaAddress))
        return;

    Other = adapter_ipv4_address_state(Adapter, 0, Adapter->ApipaAddress, NULL);
    if (Other && Adapter->ApipaAddress)
    {
        DeleteIPAddress(Adapter->NteContext);
        Adapter->NteContext = 0;
        Adapter->ApipaAddress = 0;
    }

    if (Other)
        Adapter->ApipaWaitStart = 0;
    else if (!Adapter->ApipaWaitStart)
        Adapter->ApipaWaitStart = cur_time;

    if (!Adapter->NteContext && Adapter->ApipaWaitStart)
    {
        deadline = Adapter->ApipaWaitStart + link_local_timeout(Adapter);
        if (cur_time >= deadline)
        {
            Adapter->ApipaDue = TRUE;
            state_panic(ip);
            Adapter->ApipaDue = FALSE;
        }
        else if (deadline < next)
            next = deadline;
    }
    add_timeout_ms(next, apipa_watch, ip);
}

void
apipa_address_changed(unsigned int Index)
{
    PDHCP_ADAPTER Adapter = AdapterFindIndex(Index);

    if (Adapter && !Adapter->MediaDisconnected && (!Adapter->NteContext || Adapter->ApipaAddress))
        add_timeout_ms(GetTickCount64(), apipa_watch, &Adapter->DhclientInfo);
}

static void
publish_default_gateway(HKEY Key, ULONG Gateway)
{
    struct in_addr addr;
    CHAR AddressBuffer[32];

    if (!Key)
        return;
    if (!Gateway) {
        RegDeleteValueA(Key, "DhcpDefaultGateway");
        return;
    }
    addr.S_un.S_addr = Gateway;
    RtlIpv4AddressToStringA(&addr, AddressBuffer);
    RegSetValueExA(Key, "DhcpDefaultGateway", 0, REG_SZ, (LPBYTE)AddressBuffer,
                   strlen(AddressBuffer) + 1);
}

static void
update_default_gateway(PDHCP_ADAPTER Adapter, const struct client_lease *Lease, HKEY Key)
{
    MIB_IPFORWARDROW *Route = &Adapter->RouterMib;
    ULONG Gateway = 0;
    ULONG Lifetime = Lease->lease;
    int Length = Lease->options[DHO_ROUTERS].len;
    NTSTATUS Status;
    DWORD Error;

    if (Length < 0 || Length % sizeof(Gateway)) {
        warning("Invalid routers option length: %d", Length);
        return;
    }
    if (Length)
        memcpy(&Gateway, Lease->options[DHO_ROUTERS].data, sizeof(Gateway));

    if (Route->dwForwardNextHop) {
        if (Route->dwForwardNextHop == Gateway) {
            Status = set_route_lifetime(Route, Lifetime);
            if (Status != STATUS_NOT_FOUND) {
                if (!NT_SUCCESS(Status))
                    warning("Cannot refresh DHCP route lifetime: %lx", Status);
                else
                    publish_default_gateway(Key, Gateway);
                return;
            }
        } else {
            Error = DeleteIpForwardEntry(Route);
            if (Error != NO_ERROR && Error != ERROR_NOT_FOUND) {
                warning("Cannot delete DHCP default route: %lu", Error);
                return;
            }
        }
        Route->dwForwardNextHop = 0;
        publish_default_gateway(Key, 0);
    }
    if (!Gateway)
        return;

    MIB_IPFORWARDROW NewRoute = { 0 };
    NewRoute.dwForwardProto = MIB_IPPROTO_NETMGMT;
    NewRoute.dwForwardIfIndex = Adapter->IfMib.dwIndex;
    NewRoute.dwForwardNextHop = Gateway;
    Error = CreateIpForwardEntry(&NewRoute);
    if (Error != NO_ERROR) {
        warning("Cannot create DHCP default route: %lu", Error);
        return;
    }

    *Route = NewRoute;
    Status = set_route_lifetime(Route, Lifetime);
    if (!NT_SUCCESS(Status))
        warning("Cannot set DHCP route lifetime: %lx", Status);

    publish_default_gateway(Key, Gateway);
}

static BOOL
same_route(const MIB_IPFORWARDROW *Route, const DHCP_ROUTE *Wanted)
{
    return Route->dwForwardDest == Wanted->Destination && Route->dwForwardMask == Wanted->Mask &&
           Route->dwForwardNextHop == Wanted->Gateway;
}

static void
delete_lease_routes(PDHCP_ADAPTER Adapter)
{
    while (Adapter->LeaseRouteCount)
        DeleteIpForwardEntry(&Adapter->LeaseRoutes[--Adapter->LeaseRouteCount]);
}

/* Options 121, 249, 33 and every router after the first; the count of the routers goes to Routers */
static UINT
collect_lease_routes(const struct client_lease *Lease, DHCP_ROUTE *Wanted, UINT *Routers)
{
    UINT Count = 0, Index;
    const struct option_data *Option = &Lease->options[DHO_ROUTERS];

    if (Option->len > 0 && Option->len % sizeof(ULONG) == 0)
    {
        for (Index = sizeof(ULONG); Index < (UINT)Option->len && Count < DHCP_MAX_ROUTES; Index += sizeof(ULONG))
        {
            Wanted[Count].Destination = 0;
            Wanted[Count].Mask = 0;
            memcpy(&Wanted[Count++].Gateway, Option->data + Index, sizeof(ULONG));
        }
    }
    *Routers = Count;

    Option = &Lease->options[DHO_CLASSLESS_ROUTES];
    if (!Option->len)
        Option = &Lease->options[DHO_MS_CLASSLESS_ROUTES];
    Count += dhcp_classless_routes(Option->data, Option->len, &Wanted[Count], DHCP_MAX_ROUTES - Count);
    Option = &Lease->options[DHO_STATIC_ROUTES];
    Count += dhcp_host_routes(Option->data, Option->len, &Wanted[Count], DHCP_MAX_ROUTES - Count);
    ASSERT(Count <= DHCP_MAX_ROUTES);
    return Count;
}

/* Runs before the first router is published: it may be a route this deletes */
static void
drop_lease_routes(PDHCP_ADAPTER Adapter, const struct client_lease *Lease)
{
    DHCP_ROUTE Wanted[DHCP_MAX_ROUTES];
    ULONG Lifetime = Lease->lease;
    UINT Routers, Index, Current, Count = collect_lease_routes(Lease, Wanted, &Routers);

    for (Current = 0; Current < Adapter->LeaseRouteCount;)
    {
        for (Index = 0; Index < Count && !same_route(&Adapter->LeaseRoutes[Current], &Wanted[Index]); Index++);
        if (Index < Count && NT_SUCCESS(set_route_lifetime(&Adapter->LeaseRoutes[Current], Lifetime)))
        {
            Current++;
            continue;
        }
        DeleteIpForwardEntry(&Adapter->LeaseRoutes[Current]);
        Adapter->LeaseRoutes[Current] = Adapter->LeaseRoutes[--Adapter->LeaseRouteCount];
    }
}

static void
add_lease_routes(PDHCP_ADAPTER Adapter, const struct client_lease *Lease)
{
    DHCP_ROUTE Wanted[DHCP_MAX_ROUTES];
    ULONG Lifetime = Lease->lease;
    UINT Routers, Index, Current, Count = collect_lease_routes(Lease, Wanted, &Routers);

    for (Index = 0; Index < Count; Index++)
    {
        MIB_IPFORWARDROW Route = { 0 };
        DWORD Error;

        for (Current = 0; Current < Adapter->LeaseRouteCount &&
                          !same_route(&Adapter->LeaseRoutes[Current], &Wanted[Index]); Current++);
        if (Current < Adapter->LeaseRouteCount ||
            (Adapter->RouterMib.dwForwardNextHop && same_route(&Adapter->RouterMib, &Wanted[Index])))
            continue;

        Route.dwForwardDest = Wanted[Index].Destination;
        Route.dwForwardMask = Wanted[Index].Mask;
        Route.dwForwardNextHop = Wanted[Index].Gateway;
        Route.dwForwardMetric1 = Index >= Routers;
        Route.dwForwardProto = MIB_IPPROTO_NETMGMT;
        Route.dwForwardIfIndex = Adapter->IfMib.dwIndex;
        Error = CreateIpForwardEntry(&Route);
        if (Error != NO_ERROR)
        {
            warning("Cannot create DHCP route: %lu", Error);
            continue;
        }
        ASSERT(Adapter->LeaseRouteCount < DHCP_MAX_ROUTES);
        Adapter->LeaseRoutes[Adapter->LeaseRouteCount++] = Route;
        set_route_lifetime(&Route, Lifetime);
    }
}

/* A REG_MULTI_SZ of the addresses in an option */
static void
publish_address_list(HKEY Key, PCSTR Name, const struct option_data *Option)
{
    CHAR List[64 * 16 + 1];
    DWORD Length = 0;
    int Offset;

    if (Option->len <= 0 || Option->len % (int)sizeof(struct in_addr))
    {
        RegDeleteValueA(Key, Name);
        return;
    }
    for (Offset = 0; Offset < Option->len && Length + 17 <= sizeof(List); Offset += sizeof(struct in_addr))
    {
        struct in_addr Address;

        memcpy(&Address, Option->data + Offset, sizeof(Address));
        Length += RtlIpv4AddressToStringA(&Address, List + Length) - (List + Length) + 1;
    }
    ASSERT(Length < sizeof(List));
    List[Length++] = 0;
    RegSetValueExA(Key, Name, 0, REG_MULTI_SZ, (LPBYTE)List, Length);
}

static void
set_wins_servers(PDHCP_ADAPTER Adapter, const struct client_lease *Lease)
{
    static const struct option_data None = { 0 };
    CHAR Path[200] = "SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces\\Tcpip_";
    HKEY Key;

    if (strlen(Path) + strlen(Adapter->DhclientInfo.name) >= sizeof(Path))
        return;
    strcat(Path, Adapter->DhclientInfo.name);
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, Path, 0, NULL, 0, KEY_WRITE, NULL, &Key, NULL) != ERROR_SUCCESS)
        return;
    publish_address_list(Key, "DhcpNameServerList", Lease ? &Lease->options[DHO_NETBIOS_NAME_SERVERS] : &None);
    RegCloseKey(Key);

    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters", 0, NULL, 0,
                        KEY_WRITE, NULL, &Key, NULL) != ERROR_SUCCESS)
        return;
    if (Lease && Lease->options[DHO_NETBIOS_NODE_TYPE].len == 1)
    {
        DWORD NodeType = Lease->options[DHO_NETBIOS_NODE_TYPE].data[0];

        RegSetValueExA(Key, "DhcpNodeType", 0, REG_DWORD, (LPBYTE)&NodeType, sizeof(NodeType));
    }
    else
        RegDeleteValueA(Key, "DhcpNodeType");
    if (Lease && Lease->options[DHO_NETBIOS_SCOPE].len > 0)
        RegSetValueExA(Key, "DhcpScopeID", 0, REG_SZ, Lease->options[DHO_NETBIOS_SCOPE].data,
                       Lease->options[DHO_NETBIOS_SCOPE].len + 1);
    else
        RegDeleteValueA(Key, "DhcpScopeID");
    RegCloseKey(Key);
}

void setup_adapter( PDHCP_ADAPTER Adapter, struct client_lease *new_lease ) {
    CHAR Buffer[200] = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\";
    CHAR AddressBuffer[32];
    struct in_addr addr;
    HKEY hkey;
    DWORD err = NO_ERROR;
    ULONG NewAddress = *((ULONG*)new_lease->address.iabuf);
    ULONG NewMask = new_lease->options[DHO_SUBNET_MASK].len == (int)sizeof(ULONG) ?
        *((ULONG*)new_lease->options[DHO_SUBNET_MASK].data) : dhcp_class_mask(NewAddress);
    BOOL KeepAddress = Adapter->NteContext == NewAddress && Adapter->NteNetmask == NewMask &&
                       IsAddressApplied(Adapter->IfMib.dwIndex, NewAddress, NewMask);

    strcat(Buffer, Adapter->DhclientInfo.name);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, Buffer, 0, KEY_WRITE, &hkey) != ERROR_SUCCESS)
        hkey = NULL;

    Adapter->ApipaAddress = 0;
    set_dhcp_router_discovery(Adapter, new_lease->options[DHO_ROUTER_DISCOVERY].len == 1 &&
                                       new_lease->options[DHO_ROUTER_DISCOVERY].data[0]);

    if( Adapter->NteContext && !KeepAddress )
    {
        DeleteIPAddress( Adapter->NteContext );
        Adapter->NteContext = 0;
    }

    
    if( !KeepAddress ) {
        err = AddIPAddress
            ( NewAddress,
              NewMask,
              Adapter->IfMib.dwIndex,
              &Adapter->NteContext,
              &Adapter->NteInstance );
        if (err == NO_ERROR)
        {
            Adapter->NteNetmask = NewMask;
            mark_dhcp_address(Adapter, NewAddress);
        }
    }
    if (hkey && err == NO_ERROR) {
        RegSetValueExA(hkey, "DhcpIPAddress", 0, REG_SZ, (LPBYTE)piaddr(new_lease->address), strlen(piaddr(new_lease->address))+1);
        addr.S_un.S_addr = NewMask;
        RtlIpv4AddressToStringA(&addr, AddressBuffer);
        RegSetValueExA(hkey, "DhcpSubnetMask", 0, REG_SZ, (LPBYTE)AddressBuffer, strlen(AddressBuffer)+1);
        publish_address_list(hkey, "DhcpSubnetMaskOpt", &new_lease->options[DHO_SUBNET_MASK]);
        RegSetValueExA(hkey, "DhcpServer", 0, REG_SZ, (LPBYTE)piaddr(new_lease->serveraddress), strlen(piaddr(new_lease->serveraddress))+1);

        time_t WallOffset = time(NULL) - GetMonotonicTime();
        DWORD Obtained = (DWORD)(new_lease->obtained + WallOffset);
        DWORD Expiry = (DWORD)(new_lease->expiry == TIME_MAX ? TIME_MAX : new_lease->expiry + WallOffset);
        DWORD Renewal = (DWORD)(new_lease->renewal == TIME_MAX ? TIME_MAX : new_lease->renewal + WallOffset);
        DWORD Rebind = (DWORD)(new_lease->rebind == TIME_MAX ? TIME_MAX : new_lease->rebind + WallOffset);

        RegSetValueExA(hkey, "Lease", 0, REG_DWORD, (LPBYTE)&new_lease->lease, sizeof(DWORD));
        RegSetValueExA(hkey, "LeaseObtainedTime", 0, REG_DWORD, (LPBYTE)&Obtained, sizeof(DWORD));
        RegSetValueExA(hkey, "LeaseTerminatesTime", 0, REG_DWORD, (LPBYTE)&Expiry, sizeof(DWORD));
        RegSetValueExA(hkey, "T1", 0, REG_DWORD, (LPBYTE)&Renewal, sizeof(DWORD));
        RegSetValueExA(hkey, "T2", 0, REG_DWORD, (LPBYTE)&Rebind, sizeof(DWORD));
        DWORD dwAddressType = 0;
        RegSetValueExA(hkey, "AddressType", 0, REG_DWORD, (LPBYTE)&dwAddressType, sizeof(DWORD));
    }

    if( err != NO_ERROR )
        warning("AddIPAddress: %lu", err);

    drop_lease_routes(Adapter, new_lease);
    update_default_gateway(Adapter, new_lease, hkey);
    add_lease_routes(Adapter, new_lease);
    if (hkey && Adapter->RouterMib.dwForwardNextHop)
        publish_address_list(hkey, "DhcpDefaultGateway", &new_lease->options[DHO_ROUTERS]);
    set_wins_servers(Adapter, new_lease);

    if (hkey)
        RegCloseKey(hkey);
}

void
reset_adapter( PDHCP_ADAPTER Adapter) {
    CHAR Buffer[200] = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\";
    CHAR IpAddress[] = "0.0.0.0";
    CHAR SubnetMask[] = "255.0.0.0";
    CHAR Server[] = "255.255.255.255";
    HKEY hkey;
	DWORD lease;
    time_t cur_time, new_time;

    time(&cur_time);

    strcat(Buffer, Adapter->DhclientInfo.name);
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, Buffer, 0, KEY_WRITE, &hkey) != ERROR_SUCCESS)
        hkey = NULL;

    if( Adapter->NteContext )
    {
        DeleteIPAddress( Adapter->NteContext );
        Adapter->NteContext = 0;
    }
    Adapter->ApipaAddress = 0;
    set_dhcp_router_discovery(Adapter, FALSE);

    if (hkey) {
        RegSetValueExA(hkey, "DhcpIPAddress", 0, REG_SZ, (LPBYTE)IpAddress, strlen(IpAddress)+1);
        RegSetValueExA(hkey, "DhcpSubnetMask", 0, REG_SZ, (LPBYTE)SubnetMask, strlen(SubnetMask)+1);
        RegSetValueExA(hkey, "DhcpServer", 0, REG_SZ, (LPBYTE)Server, strlen(Server)+1);

        lease = 3600;
        RegSetValueExA(hkey, "Lease", 0, REG_DWORD, (LPBYTE)&lease, sizeof(DWORD));
        RegSetValueExA(hkey, "LeaseObtainedTime", 0, REG_DWORD, (LPBYTE)&cur_time, sizeof(DWORD));
        new_time = cur_time + lease;
        RegSetValueExA(hkey, "LeaseTerminatesTime", 0, REG_DWORD, (LPBYTE)&new_time, sizeof(DWORD));
        new_time = cur_time + (lease / 2);
        RegSetValueExA(hkey, "T1", 0, REG_DWORD, (LPBYTE)&new_time, sizeof(DWORD));
        new_time = cur_time + lease - (lease / 8);
        RegSetValueExA(hkey, "T2", 0, REG_DWORD, (LPBYTE)&new_time, sizeof(DWORD));
        DWORD dwAddressType = 0;
        RegSetValueExA(hkey, "AddressType", 0, REG_DWORD, (LPBYTE)&dwAddressType, sizeof(DWORD));
    }

    if( Adapter->RouterMib.dwForwardNextHop ) {
        DeleteIpForwardEntry( &Adapter->RouterMib );
        Adapter->RouterMib.dwForwardNextHop = 0;
    }
    delete_lease_routes(Adapter);
    set_wins_servers(Adapter, NULL);

    if (hkey) {
        RegDeleteValueA(hkey, "DhcpDefaultGateway");
    }

    if (hkey)
        RegCloseKey(hkey);
}


void
bind_lease(struct interface_info *ip)
{
    PDHCP_ADAPTER Adapter;
    struct client_lease *new_lease = ip->client->new;
    time_t cur_time;

    cur_time = GetMonotonicTime();

    /* Remember the medium. */
    ip->client->new->medium = ip->client->medium;

    /* Replace the old active lease with the new one. */
    if (ip->client->active)
        free_client_lease(ip->client->active);
    ip->client->active = ip->client->new;
    ip->client->new = NULL;

    /* Set up a timeout to start the renewal process. */
    /* Timeout of zero means no timeout (some implementations seem to use
     * one day).
     */
    if( ip->client->active->renewal - cur_time )
        add_timeout(ip->client->active->renewal, state_bound, ip);

    note("bound to %s -- renewal in %ld seconds.",
         piaddr(ip->client->active->address),
         (long int)(ip->client->active->renewal - cur_time));

    ip->client->state = S_BOUND;
    ip->client->last_address = ip->client->active->address;

    Adapter = AdapterFindInfo( ip );

    if( Adapter ) {
        Adapter->ApipaWaitStart = 0;
        setup_adapter( Adapter, new_lease );
        add_timeout_ms(GetTickCount64() + 1000, lease_check, ip);
    }
    else {
        warning("Could not find adapter for info %p\n", ip);
        return;
    }
    set_name_servers( Adapter, new_lease );
    set_domain( Adapter, new_lease );
    ApiSignalLeaseChange();
}

void
unbind_lease(struct interface_info *ip)
{
    PDHCP_ADAPTER Adapter;

    if (ip->client->active) {
        free_client_lease(ip->client->active);
        ip->client->active = NULL;
    }

    Adapter = AdapterFindInfo( ip );
    if (Adapter) {
        reset_adapter(Adapter);
        unset_name_servers(Adapter);
        unset_domain(Adapter);
    }
    else {
        warning("Could not find adapter for info %p\n", ip);
        return;
    }
}

/* RFC 2131 3.1: another host answered for the leased address, so the server must not hand it out again */
static void
decline_lease(struct interface_info *ip)
{
	ip->client->xid = dhcp_random();
	make_decline(ip, ip->client->active);
	send_decline(ip);

	state_stop(ip);
	unbind_lease(ip);
	ip->client->last_address.len = 0;
	ip->client->discover_cycle = 0;
	ip->client->state = S_INIT;
	add_timeout_ms(GetTickCount64() + DHCP_DECLINE_WAIT_MS, state_init, ip);
}

static void
lease_check(void *ipp)
{
	struct interface_info *ip = ipp;
	PDHCP_ADAPTER Adapter = AdapterFindInfo(ip);
	NL_DAD_STATE State;

	if (!Adapter || !ip->client->active || !Adapter->NteContext || Adapter->ApipaAddress ||
	    !adapter_ipv4_address_state(Adapter, *(ULONG *)ip->client->active->address.iabuf, 0, &State))
		return;
	if (State == IpDadStateTentative)
		add_timeout_ms(GetTickCount64() + 1000, lease_check, ip);
	else if (State == IpDadStateDuplicate)
		decline_lease(ip);
}

/* Whether the adapter has the address of the active lease */
static BOOL
lease_applied(struct interface_info *ip)
{
	PDHCP_ADAPTER Adapter = AdapterFindInfo(ip);

	return ip->client->active && Adapter && Adapter->NteContext && !Adapter->ApipaAddress;
}

static void
drop_expired_address(struct interface_info *ip)
{
	PDHCP_ADAPTER Adapter = AdapterFindInfo(ip);

	if (GetMonotonicTime() <= ip->client->active->expiry || !lease_applied(ip))
		return;
	reset_adapter(Adapter);
	unset_name_servers(Adapter);
	unset_domain(Adapter);
	Adapter->ApipaWaitStart = 0;
}

static BOOL
read_saved_address(HKEY Key, PCSTR Name, struct in_addr *Address)
{
	CHAR Text[16];
	DWORD Type, Size = sizeof(Text) - 1;

	if (RegQueryValueExA(Key, Name, NULL, &Type, (LPBYTE)Text, &Size) != ERROR_SUCCESS || Type != REG_SZ)
		return FALSE;
	Text[Size] = 0;
	return inet_aton(Text, Address) && Address->S_un.S_addr != INADDR_ANY && Address->S_un.S_addr != INADDR_BROADCAST;
}

/* The lease the last run of the client left behind, to ask for again before anything else (RFC 2131 3.2) */
void
restore_lease(PDHCP_ADAPTER Adapter)
{
	CHAR Path[200] = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\";
	struct in_addr Address, Server;
	struct client_lease *lease;
	DWORD Type, End, Size = sizeof(End);
	time_t Left;
	HKEY Key;

	ASSERT(!Adapter->DhclientState.active);

	if (strlen(Path) + strlen(Adapter->DhclientInfo.name) >= sizeof(Path))
		return;
	strcat(Path, Adapter->DhclientInfo.name);
	if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, Path, 0, KEY_READ, &Key) != ERROR_SUCCESS)
		return;
	if (!read_saved_address(Key, "DhcpIPAddress", &Address) || !read_saved_address(Key, "DhcpServer", &Server) ||
	    RegQueryValueExA(Key, "LeaseTerminatesTime", NULL, &Type, (LPBYTE)&End, &Size) != ERROR_SUCCESS ||
	    Type != REG_DWORD || Size != sizeof(End)) {
		RegCloseKey(Key);
		return;
	}
	RegCloseKey(Key);

	Left = (time_t)End - time(NULL);
	if (Left <= 0)
		return;
	lease = calloc(1, sizeof(*lease));
	if (!lease)
		return;
	lease->address.len = sizeof(Address);
	memcpy(lease->address.iabuf, &Address, sizeof(Address));
	lease->serveraddress.len = sizeof(Server);
	memcpy(lease->serveraddress.iabuf, &Server, sizeof(Server));
	lease->expiry = lease->renewal = lease->rebind = lease_deadline(GetMonotonicTime(), (u_int32_t)Left);
	Adapter->DhclientState.active = lease;
	Adapter->DhclientState.last_address = lease->address;
}

static void
start_renew_attempt(struct interface_info *ip)
{
	ip->client->state = GetMonotonicTime() < ip->client->active->rebind ?
	    S_RENEWING : S_REBINDING;
	ip->client->xid = dhcp_random();
	make_request(ip, ip->client->active);
	ip->client->first_sending = GetMonotonicTime();
	ip->client->request_sends = 0;
}

/*
 * state_bound is called when we've successfully bound to a particular
 * lease, but the renewal time on that lease has expired.   We are
 * expected to unicast a DHCPREQUEST to the server that gave us our
 * original lease.
 */
void
state_bound(void *ipp)
{
	struct interface_info *ip = ipp;

	ASSERT_STATE(state, S_BOUND);

	/* T1 has expired. */
	if (ip->client->active->options[DHO_DHCP_SERVER_IDENTIFIER].len == 4) {
		memcpy(ip->client->destination.iabuf, ip->client->active->
		    options[DHO_DHCP_SERVER_IDENTIFIER].data, 4);
		ip->client->destination.len = 4;
	} else
		ip->client->destination = iaddr_broadcast;

	start_renew_attempt(ip);

	/* Send the first packet immediately. */
	send_request(ip);
}

/* A program asked for a renewal */
void
state_renew(void *ipp)
{
	struct interface_info *ip = ipp;

	cancel_timeout(state_bound, ip);
	cancel_timeout(send_request, ip);
	cancel_timeout(state_init, ip);
	if (ip->client->active && !ip->client->active->is_bootp && lease_applied(ip) &&
	    GetMonotonicTime() <= ip->client->active->expiry) {
		ip->client->state = S_BOUND;
		state_bound(ip);
		return;
	}
	ip->client->state = S_INIT;
	state_reboot(ip);
}

void
bootp(struct packet *packet)
{
	/* Windows 11 takes no address from a server that does not speak DHCP */
	note("BOOTREPLY from %s ignored.", piaddr(packet->client_addr));
}

void
dhcp(struct packet *packet)
{
	struct iaddrlist *ap;
	void (*handler)(struct packet *);
	char *type;

	switch (packet->packet_type) {
	case DHCPOFFER:
		handler = dhcpoffer;
		type = "DHCPOFFER";
		break;
	case DHCPNAK:
		handler = dhcpnak;
		type = "DHCPNACK";
		break;
	case DHCPACK:
		handler = dhcpack;
		type = "DHCPACK";
		break;
	default:
		return;
	}

	/* If there's a reject list, make sure this packet's sender isn't
	   on it. */
	for (ap = packet->interface->client->config->reject_list;
	    ap; ap = ap->next) {
		if (addr_eq(packet->client_addr, ap->addr)) {
			note("%s from %s rejected.", type, piaddr(ap->addr));
			return;
		}
	}
	(*handler)(packet);
}

void
dhcpoffer(struct packet *packet)
{
	struct interface_info *ip = packet->interface;
	struct client_lease *lease, *lp;
	int i;
	char *name = "DHCPOFFER";

	/* If we're not receptive to an offer right now, or if the offer
	   has an unrecognizable transaction id, then just drop it. */
	if (ip->client->state != S_SELECTING ||
            packet->interface->client->xid != packet->raw->xid ||
            (packet->interface->hw_address.hlen != packet->raw->hlen) ||
	    (memcmp(packet->interface->hw_address.haddr,
	    packet->raw->chaddr, packet->raw->hlen)))
		return;

	note("%s from %s", name, piaddr(packet->client_addr));


	/* If this lease doesn't supply the minimum required parameters,
	   blow it off. */
	for (i = 0; ip->client->config->required_options[i]; i++) {
		if (!packet->options[ip->client->config->
		    required_options[i]].len) {
			note("%s isn't satisfactory.", name);
			return;
		}
	}

	/* If we've already seen this lease, don't record it again. */
	for (lease = ip->client->offered_leases;
	    lease; lease = lease->next) {
		if (lease->address.len == sizeof(packet->raw->yiaddr) &&
		    !memcmp(lease->address.iabuf,
		    &packet->raw->yiaddr, lease->address.len)) {
			debug("%s already seen.", name);
			return;
		}
	}

	lease = packet_to_lease(packet);
	if (!lease) {
		note("packet_to_lease failed.");
		return;
	}

	/* Record the medium under which this lease was offered. */
	lease->medium = ip->client->medium;

	cancel_timeout(send_discover, ip);

	/* The address we asked for wins over any other offer, so give its server a moment to answer as well */
	if (!ip->client->requested_address.len ||
	    (lease->address.len == ip->client->requested_address.len &&
	    !memcmp(lease->address.iabuf,
	    ip->client->requested_address.iabuf,
	    ip->client->requested_address.len))) {
		lease->next = ip->client->offered_leases;
		ip->client->offered_leases = lease;
		state_selecting(ip);
		return;
	}

	/* Put the lease at the end of the list. */
	lease->next = NULL;
	if (ip->client->offered_leases) {
		for (lp = ip->client->offered_leases; lp->next; lp = lp->next)
			;	/* nothing */
		lp->next = lease;
		return;
	}
	ip->client->offered_leases = lease;
	add_timeout_ms(GetTickCount64() + DHCP_SELECT_WAIT_MS, state_selecting, ip);
}

/* Allocate a client_lease structure and initialize it from the parameters
   in the specified packet. */

struct client_lease *
packet_to_lease(struct packet *packet)
{
	struct client_lease *lease;
	int i;

	lease = malloc(sizeof(struct client_lease));

	if (!lease) {
		warning("dhcpoffer: no memory to record lease.");
		return (NULL);
	}

	memset(lease, 0, sizeof(*lease));

	/* Copy the lease options. */
	for (i = 0; i < 256; i++) {
		if (packet->options[i].len) {
			lease->options[i].data =
			    malloc(packet->options[i].len + 1);
			if (!lease->options[i].data) {
				warning("dhcpoffer: no memory for option %d", i);
				free_client_lease(lease);
				return (NULL);
			} else {
				memcpy(lease->options[i].data,
				    packet->options[i].data,
				    packet->options[i].len);
				lease->options[i].len =
				    packet->options[i].len;
				lease->options[i].data[lease->options[i].len] =
				    0;
			}
			if (!check_option(lease,i)) {
				/* ignore a bogus lease offer */
				warning("Invalid lease option - ignoring offer");
				free_client_lease(lease);
				return (NULL);
			}
		}
	}

	lease->address.len = sizeof(packet->raw->yiaddr);
	memcpy(lease->address.iabuf, &packet->raw->yiaddr, lease->address.len);
#ifdef __LIBERNT__
	if (packet->raw->siaddr.S_un.S_addr == 0)
	{
		lease->serveraddress.len = packet->client_addr.len;
		memcpy(lease->serveraddress.iabuf, &packet->client_addr.iabuf, packet->client_addr.len);
	}
	else
	{
		lease->serveraddress.len = sizeof(packet->raw->siaddr);
		memcpy(lease->serveraddress.iabuf, &packet->raw->siaddr, lease->serveraddress.len);
	}
#endif

	/* If the server name was filled out, copy it. */
	if ((!packet->options[DHO_DHCP_OPTION_OVERLOAD].len ||
	    !(packet->options[DHO_DHCP_OPTION_OVERLOAD].data[0] & 2)) &&
	    packet->raw->sname[0]) {
		lease->server_name = malloc(DHCP_SNAME_LEN + 1);
		if (!lease->server_name) {
			warning("dhcpoffer: no memory for server name.");
			free_client_lease(lease);
			return (NULL);
		}
		memcpy(lease->server_name, packet->raw->sname, DHCP_SNAME_LEN);
		lease->server_name[DHCP_SNAME_LEN]='\0';
		if (!res_hnok(lease->server_name) ) {
			warning("Bogus server name %s",  lease->server_name );
			free_client_lease(lease);
			return (NULL);
		}

	}

	/* Ditto for the filename. */
	if ((!packet->options[DHO_DHCP_OPTION_OVERLOAD].len ||
	    !(packet->options[DHO_DHCP_OPTION_OVERLOAD].data[0] & 1)) &&
	    packet->raw->file[0]) {
		/* Don't count on the NUL terminator. */
		lease->filename = malloc(DHCP_FILE_LEN + 1);
		if (!lease->filename) {
			warning("dhcpoffer: no memory for filename.");
			free_client_lease(lease);
			return (NULL);
		}
		memcpy(lease->filename, packet->raw->file, DHCP_FILE_LEN);
		lease->filename[DHCP_FILE_LEN]='\0';
	}
	return lease;
}

void
dhcpnak(struct packet *packet)
{
	struct interface_info *ip = packet->interface;

	/* If we're not receptive to an offer right now, or if the offer
	   has an unrecognizable transaction id, then just drop it. */
	if (packet->interface->client->xid != packet->raw->xid ||
	    (packet->interface->hw_address.hlen != packet->raw->hlen) ||
	    (memcmp(packet->interface->hw_address.haddr,
	    packet->raw->chaddr, packet->raw->hlen)))
		return;

	if (ip->client->state != S_REBOOTING &&
	    ip->client->state != S_REQUESTING &&
	    ip->client->state != S_RENEWING &&
	    ip->client->state != S_REBINDING)
		return;

	note("DHCPNAK from %s", piaddr(packet->client_addr));

	/* Stop sending DHCPREQUEST packets... */
	cancel_timeout(send_request, ip);
	cancel_timeout(lease_check, ip);

	if (ip->client->active)
		unbind_lease(ip);
	ip->client->last_address.len = 0;

	ip->client->discover_cycle = 0;
	ip->client->state = S_INIT;
	state_init(ip);
}

void
discover_panic(void *ipp)
{
	struct interface_info *ip = ipp;

	if (ip->client->state == S_SELECTING)
		state_panic(ip);
}

/* Send out a DHCPDISCOVER packet, and set a timeout to send out another
   one after the right interval has expired.  If we don't get an offer by
   the time we reach the panic interval, call the panic function. */

void
send_discover(void *ipp)
{
	struct interface_info *ip = ipp;
	int interval, increase = 1;
        time_t cur_time;
	ULONGLONG now;
	ULONG delay;

        DH_DbgPrint(MID_TRACE,("Doing discover on interface %p\n",ip));

        cur_time = GetMonotonicTime();

	if (dhcp_discover_restarts(ip->client->interval)) {
		ip->client->discover_cycle++;
		make_discover(ip, ip->client->active);
		ip->client->xid = ip->client->packet.xid;
		ip->client->first_sending = cur_time;
		ip->client->interval = 0;
	}

	/* Figure out how long it's been since we started transmitting. */
	interval = cur_time - ip->client->first_sending;

	/* If we're selecting media, try the whole list before doing
	   the exponential backoff, but if we've already received an
	   offer, stop looping, because we obviously have it right. */
	if (!ip->client->offered_leases &&
	    ip->client->config->media) {
		int fail = 0;

		if (ip->client->medium) {
			ip->client->medium = ip->client->medium->next;
			increase = 0;
		}
		if (!ip->client->medium) {
			if (fail)
				error("No valid media types for %s!", ip->name);
			ip->client->medium = ip->client->config->media;
			increase = 1;
		}

		note("Trying medium \"%s\" %d", ip->client->medium->string,
		    increase);
                /* XXX Support other media types eventually */
	}

	if (increase || !ip->client->interval)
		ip->client->interval =
		    dhcp_retransmit_interval(ip->client->interval);
	delay = dhcp_retransmit_delay_ms(ip->client->interval, dhcp_random());

	now = GetTickCount64();

	/* Record the number of seconds since we started sending. */
	if (interval < 65536)
		ip->client->packet.secs = htons(interval);
	else
		ip->client->packet.secs = htons(65535);
	ip->client->secs = ip->client->packet.secs;

	note("DHCPDISCOVER on %s to %s port %d interval %ld",
	    ip->name, inet_ntoa(sockaddr_broadcast.sin_addr),
	    ntohs(sockaddr_broadcast.sin_port), (long int)ip->client->interval);

	/* Send out a packet. */
	(void)send_packet(ip, &ip->client->packet, ip->client->packet_length,
	    inaddr_any, &sockaddr_broadcast, NULL);

        DH_DbgPrint(MID_TRACE,("discover timeout: now %I64u -> then %I64u\n",
                               now, now + delay));

	add_timeout_ms(now + delay, send_discover, ip);
}

/*
 * state_panic gets called if we haven't received any offers in a preset
 * amount of time.   When this happens, we try to use existing leases
 * that haven't yet expired, and failing that, we call the client script
 * and hope it can do something.
 */
void
state_panic(void *ipp)
{
    CHAR szKeyNameBuffer[200] = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\";
    CHAR Server[] = "255.255.255.255";
    CHAR SubnetMask[] = "255.255.0.0";
    CHAR AddressBuffer[32];
    struct interface_info *ip = ipp;
    IPAddr IpAddress;
    HKEY hKey = NULL;
    PDHCP_ADAPTER Adapter = AdapterFindInfo(ip);
    NTSTATUS Status;
    DWORD lease = 0;
    time_t cur_time, never_time = 0x7FFFFFFF;
    struct in_addr addr;
    DWORD dwAddressType = 0;

    note("No DHCPOFFERS received.");

    cur_time = GetMonotonicTime();

    if (Adapter)
    {
        strcat(szKeyNameBuffer, Adapter->DhclientInfo.name);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, szKeyNameBuffer, 0, KEY_WRITE, &hKey) != ERROR_SUCCESS)
            hKey = NULL;
    }

    if (Adapter && !Adapter->NteContext)
    {
        DH_DbgPrint(MID_TRACE,("DHCPCSVC: Failed to receive a response from a DHCP server\n"));
        if ((Adapter->AlternateConfiguration != NULL) &&
            (Adapter->AlternateConfiguration->IpAddress != 0))
        {
            /* Use the alternate configuration */
            DH_DbgPrint(MID_TRACE,("DHCPCSVC: The alternate configuration will be used.\n"));

            /* IPAddress & SubnetMask */
            Status = AddIPAddress(htonl(Adapter->AlternateConfiguration->IpAddress),
                                  htonl(Adapter->AlternateConfiguration->SubnetMask),
                                  Adapter->IfMib.dwIndex,
                                  &Adapter->NteContext,
                                  &Adapter->NteInstance);
            if (!NT_SUCCESS(Status))
            {
                DH_DbgPrint(MID_TRACE,("AddIPAddress: %lx\n", Status));
            }
            else
            {
                Adapter->NteNetmask = htonl(Adapter->AlternateConfiguration->SubnetMask);
            }

            /* DefaultGateway */
            if (Adapter->AlternateConfiguration->DefaultGateway != 0)
            {
                Adapter->RouterMib.dwForwardDest = 0; /* Default route */
                Adapter->RouterMib.dwForwardMask = 0;
                Adapter->RouterMib.dwForwardMetric1 = 0;
                Adapter->RouterMib.dwForwardIfIndex = Adapter->IfMib.dwIndex;

                if (Adapter->RouterMib.dwForwardNextHop)
                {
                    /* If we set a default route before, delete it before continuing */
                    DeleteIpForwardEntry(&Adapter->RouterMib);
                }

                Adapter->RouterMib.dwForwardNextHop = htonl(Adapter->AlternateConfiguration->DefaultGateway);

                Status = CreateIpForwardEntry(&Adapter->RouterMib);
                if (!NT_SUCCESS(Status))
                    DH_DbgPrint(MID_TRACE,("CreateIpForwardEntry: %lx\n", Status));
            }

            if (hKey)
            {
                addr.S_un.S_addr = htonl(Adapter->AlternateConfiguration->IpAddress);
                RtlIpv4AddressToStringA(&addr, AddressBuffer);
                RegSetValueExA(hKey, "DhcpIPAddress", 0, REG_SZ, (LPBYTE)AddressBuffer, strlen(AddressBuffer) + 1);
                addr.S_un.S_addr = htonl(Adapter->AlternateConfiguration->SubnetMask);
                RtlIpv4AddressToStringA(&addr, AddressBuffer);
                RegSetValueExA(hKey, "DhcpSubnetMask", 0, REG_SZ, (LPBYTE)AddressBuffer, strlen(AddressBuffer) + 1);
                if (Adapter->AlternateConfiguration->DefaultGateway != 0)
                {
                    addr.S_un.S_addr = htonl(Adapter->AlternateConfiguration->DefaultGateway);
                    RtlIpv4AddressToStringA(&addr, AddressBuffer);
                    RegSetValueExA(hKey, "DhcpDefaultGateway", 0, REG_SZ, (LPBYTE)AddressBuffer, strlen(AddressBuffer) + 1);
                }
                else
                {
                    RegDeleteValueA(hKey, "DhcpDefaultGateway");
                }
                RegSetValueExA(hKey, "DhcpServer", 0, REG_SZ, (LPBYTE)Server, strlen(Server) + 1);
                RegDeleteValueA(hKey, "DhcpDomain");

                if (Adapter->AlternateConfiguration->DnsServer1 != 0)
                {
                    char *pPtr;
                    addr.S_un.S_addr = htonl(Adapter->AlternateConfiguration->DnsServer1);
                    pPtr = RtlIpv4AddressToStringA(&addr, AddressBuffer);
                    if (Adapter->AlternateConfiguration->DnsServer2 != 0)
                    {
                        *pPtr = ' ';
                        pPtr++;
                        addr.S_un.S_addr = htonl(Adapter->AlternateConfiguration->DnsServer2);
                        RtlIpv4AddressToStringA(&addr, pPtr);
                    }

                    RegSetValueExA(hKey, "DhcpNameServer", 0, REG_SZ, (LPBYTE)AddressBuffer, strlen(AddressBuffer) + 1);
                }
                else
                {
                    RegDeleteValueA(hKey, "DhcpNameServer");
                }

                RegDeleteValueA(hKey, "IPAutoconfigurationAddress");
                RegDeleteValueA(hKey, "IPAutoconfigurationMask");

                RegSetValueExA(hKey, "Lease", 0, REG_DWORD, (LPBYTE)&lease, sizeof(DWORD));
                RegSetValueExA(hKey, "LeaseObtainedTime", 0, REG_DWORD, (LPBYTE)&cur_time, sizeof(DWORD));
                RegSetValueExA(hKey, "LeaseTerminatesTime", 0, REG_DWORD, (LPBYTE)&never_time, sizeof(DWORD));
                RegSetValueExA(hKey, "T1", 0, REG_DWORD, (LPBYTE)&cur_time, sizeof(DWORD));
                RegSetValueExA(hKey, "T2", 0, REG_DWORD, (LPBYTE)&cur_time, sizeof(DWORD));
                RegSetValueExA(hKey, "AddressType", 0, REG_DWORD, (LPBYTE)&dwAddressType, sizeof(DWORD));
            }
        }
        else if (Adapter->ApipaDue && adapter_autoconfig_enabled(Adapter) &&
                 !adapter_ipv4_address_state(Adapter, 0, 0, NULL))
        {
            /* Generate an automatic private address */
            DH_DbgPrint(MID_TRACE,("DHCPCSVC: An automatic private address will be assigned.\n"));

            IpAddress = dhcp_autoconfig_address(ip->hw_address.haddr, ip->hw_address.hlen, Adapter->ApipaAttempt);

            DH_DbgPrint(MID_TRACE,("DHCPCSVC: Using automatic private address\n"));
            Status = AddIPAddress(IpAddress,
                                  htonl(0xFFFF0000), // 255.255.0.0
                                  Adapter->IfMib.dwIndex,
                                  &Adapter->NteContext,
                                  &Adapter->NteInstance);
            if (!NT_SUCCESS(Status))
            {
                DH_DbgPrint(MID_TRACE,("AddIPAddress: %lx\n", Status));
            }
            else
            {
                Adapter->NteNetmask = htonl(0xFFFF0000);
                Adapter->ApipaAddress = IpAddress;
                add_timeout(cur_time + 1, apipa_check, ip);
            }

            if (hKey)
            {
                addr.S_un.S_addr = IpAddress;
                RtlIpv4AddressToStringA(&addr, AddressBuffer);
                RegSetValueExA(hKey, "DhcpIPAddress", 0, REG_SZ, (LPBYTE)AddressBuffer, strlen(AddressBuffer) + 1);
                RegSetValueExA(hKey, "DhcpSubnetMask", 0, REG_SZ, (LPBYTE)SubnetMask, strlen(SubnetMask) + 1);
                RegSetValueExA(hKey, "DhcpServer", 0, REG_SZ, (LPBYTE)Server, strlen(Server) + 1);
                RegDeleteValueA(hKey, "DhcpDefaultGateway");
                RegDeleteValueA(hKey, "DhcpDomain");
                RegDeleteValueA(hKey, "DhcpNameServer");

                RegSetValueExA(hKey, "IPAutoconfigurationAddress", 0, REG_SZ, (LPBYTE)AddressBuffer, strlen(AddressBuffer) + 1);
                RegSetValueExA(hKey, "IPAutoconfigurationMask", 0, REG_SZ, (LPBYTE)SubnetMask, strlen(SubnetMask) + 1);

                RegSetValueExA(hKey, "Lease", 0, REG_DWORD, (LPBYTE)&lease, sizeof(DWORD));
                RegSetValueExA(hKey, "LeaseObtainedTime", 0, REG_DWORD, (LPBYTE)&cur_time, sizeof(DWORD));
                RegSetValueExA(hKey, "LeaseTerminatesTime", 0, REG_DWORD, (LPBYTE)&never_time, sizeof(DWORD));
                RegSetValueExA(hKey, "T1", 0, REG_DWORD, (LPBYTE)&cur_time, sizeof(DWORD));
                RegSetValueExA(hKey, "T2", 0, REG_DWORD, (LPBYTE)&cur_time, sizeof(DWORD));
                dwAddressType = 1;
                RegSetValueExA(hKey, "AddressType", 0, REG_DWORD, (LPBYTE)&dwAddressType, sizeof(DWORD));
            }
        }
    }

    if (hKey)
        RegCloseKey(hKey);
}

void
send_request(void *ipp)
{
	struct interface_info *ip = ipp;
	struct sockaddr_in destination = { 0 };
	struct in_addr from;
	int interval;
        time_t cur_time;
	ULONGLONG now, deadline;
	ULONG delay;

        cur_time = GetMonotonicTime();

	/* Figure out how long it's been since we started transmitting. */
	interval = cur_time - ip->client->first_sending;

	if (ip->client->state == S_REBOOTING &&
	    ip->client->request_sends == (lease_applied(ip) ? DHCP_REBOOT_SENDS : 1)) {
		if (!lease_applied(ip)) {
			ip->client->discover_cycle = 0;
			ip->client->state = S_INIT;
			state_init(ip);
			return;
		}
		/* Windows 11 asks twice, the second time for a broadcast answer, and then goes on with the lease */
		if (ip->client->discover_cycle) {
			ip->client->discover_cycle = 0;
			ip->client->state = S_BOUND;
			add_timeout(ip->client->active->renewal, state_bound, ip);
			ApiSignalLeaseChange();
			return;
		}
		ip->client->discover_cycle++;
		ip->client->xid = dhcp_random();
		make_request(ip, ip->client->active);
		ip->client->first_sending = cur_time;
		ip->client->request_sends = 0;
		interval = 0;
	}

	if (ip->client->state == S_REQUESTING &&
	    ip->client->request_sends == DHCP_REQUEST_SENDS) {
		ip->client->discover_cycle++;
		ip->client->state = S_INIT;
		state_init(ip);
		return;
	}

	/* If we're in the reboot state, make sure the media is set up
	   correctly. */
	if (ip->client->state == S_REBOOTING &&
	    !ip->client->medium &&
	    ip->client->active->medium ) {
		/* If the medium we chose won't fly, go to INIT state. */
                /* XXX Nothing for now */

		/* Record the medium. */
		ip->client->medium = ip->client->active->medium;
	}

	/* Windows 11 gives the address up, asks for it once more and looks for a server 6 s later */
	if ((ip->client->state == S_RENEWING ||
	    ip->client->state == S_REBINDING) &&
	    cur_time > ip->client->active->expiry) {
		state_reboot(ip);
		return;
	}

	now = GetTickCount64();
	if (ip->client->state == S_RENEWING ||
	    ip->client->state == S_REBINDING) {
		ULONGLONG rebind = (ULONGLONG)ip->client->active->rebind * 1000;
		ULONGLONG expiry = (ULONGLONG)ip->client->active->expiry * 1000;

		/* RFC 2131 4.4.5: the next attempt waits half the time left to T2, or to the expiry after T2 */
		if (ip->client->request_sends == DHCP_RENEW_SENDS) {
			ip->client->request_sends++;
			add_timeout_ms(dhcp_renew_next_attempt_ms(now,
			    now < rebind ? rebind : expiry), send_request, ip);
			return;
		}
		if (ip->client->request_sends > DHCP_RENEW_SENDS) {
			start_renew_attempt(ip);
			interval = 0;
		}
	}

	if (ip->client->state == S_REBOOTING && !lease_applied(ip))
		delay = DHCP_EXPIRED_WAIT_MS;
	else
		delay = dhcp_request_timeout_ms(ip->client->request_sends,
		    dhcp_random());

	/* If the backoff would take us to the expiry time, just set the
	   timeout to the expiry time. */
	if (ip->client->state == S_RENEWING ||
	    ip->client->state == S_REBINDING) {
		deadline = ((ULONGLONG)ip->client->active->expiry + 1) * 1000;
		if (now + delay > deadline)
			delay = (ULONG)(deadline > now ? deadline - now : 0);
	}

	/* Windows 11 broadcasts the last DHCPREQUEST of each RENEWING attempt */
	if (ip->client->state == S_RENEWING &&
	    ip->client->request_sends < DHCP_RENEW_UNICAST_SENDS)
		memcpy(&destination.sin_addr.s_addr,
		    ip->client->destination.iabuf,
		    sizeof(destination.sin_addr.s_addr));
	else
		destination.sin_addr.s_addr = INADDR_BROADCAST;
	destination.sin_port = htons(REMOTE_PORT);
	destination.sin_family = AF_INET;
//	destination.sin_len = sizeof(destination);

	if (ip->client->state == S_RENEWING ||
	    ip->client->state == S_REBINDING)
		memcpy(&from, ip->client->active->address.iabuf,
		    sizeof(from));
	else
		from.s_addr = INADDR_ANY;

	/* Record the number of seconds since we started sending. */
	if (ip->client->state == S_REQUESTING)
		ip->client->packet.secs = ip->client->secs;
	else {
		if (interval < 65536)
			ip->client->packet.secs = htons(interval);
		else
			ip->client->packet.secs = htons(65535);
	}

	note("DHCPREQUEST on %s to %s port %d", ip->name,
	    inet_ntoa(destination.sin_addr), ntohs(destination.sin_port));

	/* Send out a packet. */
	(void) send_packet(ip, &ip->client->packet, ip->client->packet_length,
	    from, &destination, NULL);

	ip->client->request_sends++;
	add_timeout_ms(now + delay, send_request, ip);
}

void
send_decline(void *ipp)
{
	struct interface_info *ip = ipp;

	note("DHCPDECLINE on %s to %s port %d", ip->name,
	    inet_ntoa(sockaddr_broadcast.sin_addr),
	    ntohs(sockaddr_broadcast.sin_port));

	/* Send out a packet. */
	(void) send_packet(ip, &ip->client->packet, ip->client->packet_length,
	    inaddr_any, &sockaddr_broadcast, NULL);
}

void
send_release(void *ipp)
{
	struct interface_info *ip = ipp;
	struct sockaddr_in destination = { 0 };
	struct in_addr from;

	memcpy(&destination.sin_addr.s_addr,
		   ip->client->destination.iabuf,
		   sizeof(destination.sin_addr.s_addr));
	destination.sin_port = htons(REMOTE_PORT);
	destination.sin_family = AF_INET;

	memcpy(&from, ip->client->active->address.iabuf,
	    sizeof(from));

	note("DHCPRELEASE on %s to %s port %d", ip->name,
	    inet_ntoa(destination.sin_addr), ntohs(destination.sin_port));

	/* Send out a packet. */
	(void) send_packet(ip, &ip->client->packet, ip->client->packet_length,
	    from, &destination, NULL);
}

void
make_discover(struct interface_info *ip, struct client_lease *lease)
{
	unsigned char discover = DHCPDISCOVER;
	struct tree_cache *options[256] = { NULL };
	struct tree_cache option_elements[256] = { 0 };
	int i;

	memset(&ip->client->packet, 0, sizeof(ip->client->packet));

	/* Set DHCP_MESSAGE_TYPE to DHCPDISCOVER */
	i = DHO_DHCP_MESSAGE_TYPE;
	options[i] = &option_elements[i];
	options[i]->value = &discover;
	options[i]->len = sizeof(discover);
	options[i]->buf_size = sizeof(discover);
	options[i]->timeout = 0xFFFFFFFF;

	/* Request the options we want */
	i  = DHO_DHCP_PARAMETER_REQUEST_LIST;
	options[i] = &option_elements[i];
	options[i]->value = ip->client->config->requested_options;
	options[i]->len = ip->client->config->requested_option_count;
	options[i]->buf_size =
		ip->client->config->requested_option_count;
	options[i]->timeout = 0xFFFFFFFF;

	/* If we had an address, try to get it again. */
	ip->client->requested_address = lease ? lease->address : ip->client->last_address;
	if (ip->client->requested_address.len) {
		i = DHO_DHCP_REQUESTED_ADDRESS;
		options[i] = &option_elements[i];
		options[i]->value = ip->client->requested_address.iabuf;
		options[i]->len = ip->client->requested_address.len;
		options[i]->buf_size = ip->client->requested_address.len;
		options[i]->timeout = 0xFFFFFFFF;
	}

	/* Send any options requested in the config file. */
	for (i = 0; i < 256; i++)
		if (!options[i] && i != DHO_CLIENT_FQDN &&
		    ip->client->config->send_options[i].data) {
			options[i] = &option_elements[i];
			options[i]->value =
			    ip->client->config->send_options[i].data;
			options[i]->len =
			    ip->client->config->send_options[i].len;
			options[i]->buf_size =
			    ip->client->config->send_options[i].len;
			options[i]->timeout = 0xFFFFFFFF;
		}

	/* Set up the option buffer... */
	ip->client->packet_length = cons_options(NULL, &ip->client->packet, 0,
	    options);
	if (ip->client->packet_length < BOOTP_MIN_LEN)
		ip->client->packet_length = BOOTP_MIN_LEN;

	ip->client->packet.op = BOOTREQUEST;
	ip->client->packet.htype = ip->hw_address.htype;
	ip->client->packet.hlen = ip->hw_address.hlen;
	ip->client->packet.hops = 0;
	ip->client->packet.xid = dhcp_random();
	ip->client->packet.secs = 0; /* filled in by send_discover. */
	ip->client->packet.flags = dhcp_discover_broadcast(ip->client->discover_cycle) ? htons(BOOTP_BROADCAST) : 0;

	memset(&(ip->client->packet.ciaddr),
	    0, sizeof(ip->client->packet.ciaddr));
	memset(&(ip->client->packet.yiaddr),
	    0, sizeof(ip->client->packet.yiaddr));
	memset(&(ip->client->packet.siaddr),
	    0, sizeof(ip->client->packet.siaddr));
	memset(&(ip->client->packet.giaddr),
	    0, sizeof(ip->client->packet.giaddr));
	memcpy(ip->client->packet.chaddr,
	    ip->hw_address.haddr, ip->hw_address.hlen);
}


void
make_request(struct interface_info *ip, struct client_lease * lease)
{
	unsigned char request = DHCPREQUEST;
	struct tree_cache *options[256] = { NULL };
	struct tree_cache option_elements[256];
	int i;

	memset(&ip->client->packet, 0, sizeof(ip->client->packet));

	/* Set DHCP_MESSAGE_TYPE to DHCPREQUEST */
	i = DHO_DHCP_MESSAGE_TYPE;
	options[i] = &option_elements[i];
	options[i]->value = &request;
	options[i]->len = sizeof(request);
	options[i]->buf_size = sizeof(request);
	options[i]->timeout = 0xFFFFFFFF;

	/* Request the options we want */
	i = DHO_DHCP_PARAMETER_REQUEST_LIST;
	options[i] = &option_elements[i];
	options[i]->value = ip->client->config->requested_options;
	options[i]->len = ip->client->config->requested_option_count;
	options[i]->buf_size =
		ip->client->config->requested_option_count;
	options[i]->timeout = 0xFFFFFFFF;

	/* If we are requesting an address that hasn't yet been assigned
	   to us, use the DHCP Requested Address option. */
	if (ip->client->state == S_REQUESTING &&
	    lease->options[DHO_DHCP_SERVER_IDENTIFIER].len) {
		/* Send back the server identifier... */
		i = DHO_DHCP_SERVER_IDENTIFIER;
		options[i] = &option_elements[i];
		options[i]->value = lease->options[i].data;
		options[i]->len = lease->options[i].len;
		options[i]->buf_size = lease->options[i].len;
		options[i]->timeout = 0xFFFFFFFF;
	}
	if (ip->client->state == S_REQUESTING ||
	    ip->client->state == S_REBOOTING) {
		ip->client->requested_address = lease->address;
		i = DHO_DHCP_REQUESTED_ADDRESS;
		options[i] = &option_elements[i];
		options[i]->value = lease->address.iabuf;
		options[i]->len = lease->address.len;
		options[i]->buf_size = lease->address.len;
		options[i]->timeout = 0xFFFFFFFF;
	} else
		ip->client->requested_address.len = 0;

	/* Send any options requested in the config file. */
	for (i = 0; i < 256; i++)
		if (!options[i] &&
		    ip->client->config->send_options[i].data) {
			options[i] = &option_elements[i];
			options[i]->value =
			    ip->client->config->send_options[i].data;
			options[i]->len =
			    ip->client->config->send_options[i].len;
			options[i]->buf_size =
			    ip->client->config->send_options[i].len;
			options[i]->timeout = 0xFFFFFFFF;
		}

	/* Set up the option buffer... */
	ip->client->packet_length = cons_options(NULL, &ip->client->packet, 0,
	    options);
	if (ip->client->packet_length < BOOTP_MIN_LEN)
		ip->client->packet_length = BOOTP_MIN_LEN;

	ip->client->packet.op = BOOTREQUEST;
	ip->client->packet.htype = ip->hw_address.htype;
	ip->client->packet.hlen = ip->hw_address.hlen;
	ip->client->packet.hops = 0;
	ip->client->packet.xid = ip->client->xid;
	ip->client->packet.secs = 0; /* Filled in by send_request. */

	/* If we own the address we're requesting, put it in ciaddr;
	   otherwise set ciaddr to zero. */
	if (ip->client->state == S_BOUND ||
	    ip->client->state == S_RENEWING ||
	    ip->client->state == S_REBINDING) {
		memcpy(&ip->client->packet.ciaddr,
		    lease->address.iabuf, lease->address.len);
		ip->client->packet.flags = 0;
	} else {
		memset(&ip->client->packet.ciaddr, 0,
		    sizeof(ip->client->packet.ciaddr));
		ip->client->packet.flags = dhcp_discover_broadcast(ip->client->discover_cycle) ? htons(BOOTP_BROADCAST) : 0;
	}

	memset(&ip->client->packet.yiaddr, 0,
	    sizeof(ip->client->packet.yiaddr));
	memset(&ip->client->packet.siaddr, 0,
	    sizeof(ip->client->packet.siaddr));
	memset(&ip->client->packet.giaddr, 0,
	    sizeof(ip->client->packet.giaddr));
	memcpy(ip->client->packet.chaddr,
	    ip->hw_address.haddr, ip->hw_address.hlen);
}

void
make_decline(struct interface_info *ip, struct client_lease *lease)
{
	struct tree_cache *options[256] = { NULL }, message_type_tree;
	struct tree_cache requested_address_tree;
	struct tree_cache server_id_tree, client_id_tree;
	unsigned char decline = DHCPDECLINE;
	int i;

	memset(&ip->client->packet, 0, sizeof(ip->client->packet));

	/* Set DHCP_MESSAGE_TYPE to DHCPDECLINE */
	i = DHO_DHCP_MESSAGE_TYPE;
	options[i] = &message_type_tree;
	options[i]->value = &decline;
	options[i]->len = sizeof(decline);
	options[i]->buf_size = sizeof(decline);
	options[i]->timeout = 0xFFFFFFFF;

	/* Send back the server identifier... */
	i = DHO_DHCP_SERVER_IDENTIFIER;
	options[i] = &server_id_tree;
	options[i]->value = lease->options[i].data;
	options[i]->len = lease->options[i].len;
	options[i]->buf_size = lease->options[i].len;
	options[i]->timeout = 0xFFFFFFFF;

	/* Send back the address we're declining. */
	i = DHO_DHCP_REQUESTED_ADDRESS;
	options[i] = &requested_address_tree;
	options[i]->value = lease->address.iabuf;
	options[i]->len = lease->address.len;
	options[i]->buf_size = lease->address.len;
	options[i]->timeout = 0xFFFFFFFF;

	/* Send the uid if the user supplied one. */
	i = DHO_DHCP_CLIENT_IDENTIFIER;
	if (ip->client->config->send_options[i].len) {
		options[i] = &client_id_tree;
		options[i]->value = ip->client->config->send_options[i].data;
		options[i]->len = ip->client->config->send_options[i].len;
		options[i]->buf_size = ip->client->config->send_options[i].len;
		options[i]->timeout = 0xFFFFFFFF;
	}


	/* Set up the option buffer... */
	ip->client->packet_length = cons_options(NULL, &ip->client->packet, 0,
	    options);
	if (ip->client->packet_length < BOOTP_MIN_LEN)
		ip->client->packet_length = BOOTP_MIN_LEN;

	ip->client->packet.op = BOOTREQUEST;
	ip->client->packet.htype = ip->hw_address.htype;
	ip->client->packet.hlen = ip->hw_address.hlen;
	ip->client->packet.hops = 0;
	ip->client->packet.xid = ip->client->xid;
	ip->client->packet.secs = 0; /* Filled in by send_request. */
	ip->client->packet.flags = 0;

	/* ciaddr must always be zero. */
	memset(&ip->client->packet.ciaddr, 0,
	    sizeof(ip->client->packet.ciaddr));
	memset(&ip->client->packet.yiaddr, 0,
	    sizeof(ip->client->packet.yiaddr));
	memset(&ip->client->packet.siaddr, 0,
	    sizeof(ip->client->packet.siaddr));
	memset(&ip->client->packet.giaddr, 0,
	    sizeof(ip->client->packet.giaddr));
	memcpy(ip->client->packet.chaddr,
	    ip->hw_address.haddr, ip->hw_address.hlen);
}

void
make_release(struct interface_info *ip, struct client_lease *lease)
{
	struct tree_cache *options[256] = { NULL }, message_type_tree;
	struct tree_cache server_id_tree, client_id_tree;
	unsigned char release = DHCPRELEASE;
	int i;

	memset(&ip->client->packet, 0, sizeof(ip->client->packet));

	/* Set DHCP_MESSAGE_TYPE to DHCPRELEASE */
	i = DHO_DHCP_MESSAGE_TYPE;
	options[i] = &message_type_tree;
	options[i]->value = &release;
	options[i]->len = sizeof(release);
	options[i]->buf_size = sizeof(release);
	options[i]->timeout = 0xFFFFFFFF;

	/* Send back the server identifier... */
	i = DHO_DHCP_SERVER_IDENTIFIER;
	options[i] = &server_id_tree;
	options[i]->value = lease->options[i].data;
	options[i]->len = lease->options[i].len;
	options[i]->buf_size = lease->options[i].len;
	options[i]->timeout = 0xFFFFFFFF;

	/* Send the uid if the user supplied one. */
	i = DHO_DHCP_CLIENT_IDENTIFIER;
	if (ip->client->config->send_options[i].len)
	{
		options[i] = &client_id_tree;
		options[i]->value = ip->client->config->send_options[i].data;
		options[i]->len = ip->client->config->send_options[i].len;
		options[i]->buf_size = ip->client->config->send_options[i].len;
		options[i]->timeout = 0xFFFFFFFF;
	}

	/* Set up the option buffer... */
	ip->client->packet_length = cons_options(NULL, &ip->client->packet, 0, options);
	if (ip->client->packet_length < BOOTP_MIN_LEN)
		ip->client->packet_length = BOOTP_MIN_LEN;

	ip->client->packet.op = BOOTREQUEST;
	ip->client->packet.htype = ip->hw_address.htype;
	ip->client->packet.hlen = ip->hw_address.hlen;
	ip->client->packet.hops = 0;
	ip->client->packet.xid = 0;
	ip->client->packet.secs = 0;
	ip->client->packet.flags = 0;

	/* ciaddr is the address to be released */
	memcpy(&ip->client->packet.ciaddr,
	    lease->address.iabuf, lease->address.len);
	memset(&ip->client->packet.yiaddr, 0,
	    sizeof(ip->client->packet.yiaddr));
	memset(&ip->client->packet.siaddr, 0,
	    sizeof(ip->client->packet.siaddr));
	memset(&ip->client->packet.giaddr, 0,
	    sizeof(ip->client->packet.giaddr));
	memcpy(ip->client->packet.chaddr,
	    ip->hw_address.haddr, ip->hw_address.hlen);
}

void
free_client_lease(struct client_lease *lease)
{
	int i;

	if (lease->server_name)
		free(lease->server_name);
	if (lease->filename)
		free(lease->filename);
	for (i = 0; i < 256; i++) {
		if (lease->options[i].len)
			free(lease->options[i].data);
	}
	free(lease);
}

FILE *leaseFile;

void
rewrite_client_leases(struct interface_info *ifi)
{
	struct client_lease *lp;

	if (!leaseFile) {
		leaseFile = fopen(path_dhclient_db, "w");
		if (!leaseFile)
			error("can't create %s", path_dhclient_db);
	} else {
		fflush(leaseFile);
		rewind(leaseFile);
	}

	for (lp = ifi->client->leases; lp; lp = lp->next)
		write_client_lease(ifi, lp, 1);
	if (ifi->client->active)
		write_client_lease(ifi, ifi->client->active, 1);

	fflush(leaseFile);
}

void
write_client_lease(struct interface_info *ip, struct client_lease *lease,
    int rewrite)
{
	static int leases_written;
	struct tm *t;
	int i;

	if (!rewrite) {
		if (leases_written++ > 20) {
			rewrite_client_leases(ip);
			leases_written = 0;
		}
	}

	/* If the lease came from the config file, we don't need to stash
	   a copy in the lease database. */
	if (lease->is_static)
		return;

	if (!leaseFile) {	/* XXX */
		leaseFile = fopen(path_dhclient_db, "w");
		if (!leaseFile) {
			error("can't create %s", path_dhclient_db);
                        return;
                }
	}

	fprintf(leaseFile, "lease {\n");
	if (lease->is_bootp)
		fprintf(leaseFile, "  bootp;\n");
	fprintf(leaseFile, "  interface \"%s\";\n", ip->name);
	fprintf(leaseFile, "  fixed-address %s;\n", piaddr(lease->address));
	if (lease->filename)
		fprintf(leaseFile, "  filename \"%s\";\n", lease->filename);
	if (lease->server_name)
		fprintf(leaseFile, "  server-name \"%s\";\n",
		    lease->server_name);
	if (lease->medium)
		fprintf(leaseFile, "  medium \"%s\";\n", lease->medium->string);
	for (i = 0; i < 256; i++)
		if (lease->options[i].len)
			fprintf(leaseFile, "  option %s %s;\n",
			    dhcp_options[i].name,
			    pretty_print_option(i, lease->options[i].data,
			    lease->options[i].len, 1, 1));

	t = gmtime(&lease->renewal);
        if (t)
	    fprintf(leaseFile, "  renew %d %d/%d/%d %02d:%02d:%02d;\n",
	        t->tm_wday, t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
	        t->tm_hour, t->tm_min, t->tm_sec);
	t = gmtime(&lease->rebind);
        if (t)
	    fprintf(leaseFile, "  rebind %d %d/%d/%d %02d:%02d:%02d;\n",
	         t->tm_wday, t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
	         t->tm_hour, t->tm_min, t->tm_sec);
	t = gmtime(&lease->expiry);
        if (t)
	    fprintf(leaseFile, "  expire %d %d/%d/%d %02d:%02d:%02d;\n",
	        t->tm_wday, t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
	        t->tm_hour, t->tm_min, t->tm_sec);
	fprintf(leaseFile, "}\n");
	fflush(leaseFile);
}

void
priv_script_init(struct interface_info *ip, char *reason, char *medium)
{
	if (ip) {
            // XXX Do we need to do anything?
        }
}

void
priv_script_write_params(struct interface_info *ip, char *prefix, struct client_lease *lease)
{
	u_int8_t dbuf[1500];
	int i, len = 0;

#if 0
	script_set_env(ip->client, prefix, "ip_address",
	    piaddr(lease->address));
#endif

	if (lease->options[DHO_SUBNET_MASK].len &&
	    (lease->options[DHO_SUBNET_MASK].len <
	    sizeof(lease->address.iabuf))) {
		struct iaddr netmask, subnet, broadcast;

		memcpy(netmask.iabuf, lease->options[DHO_SUBNET_MASK].data,
		    lease->options[DHO_SUBNET_MASK].len);
		netmask.len = lease->options[DHO_SUBNET_MASK].len;

		subnet = subnet_number(lease->address, netmask);
		if (subnet.len) {
#if 0
			script_set_env(ip->client, prefix, "network_number",
			    piaddr(subnet));
#endif
			if (!lease->options[DHO_BROADCAST_ADDRESS].len) {
				broadcast = broadcast_addr(subnet, netmask);
				if (broadcast.len)
#if 0
					script_set_env(ip->client, prefix,
					    "broadcast_address",
					    piaddr(broadcast));
#else
                                ;
#endif
			}
		}
	}

#if 0
	if (lease->filename)
		script_set_env(ip->client, prefix, "filename", lease->filename);
	if (lease->server_name)
		script_set_env(ip->client, prefix, "server_name",
		    lease->server_name);
#endif

	for (i = 0; i < 256; i++) {
		u_int8_t *dp = NULL;

		if (ip->client->config->defaults[i].len) {
			if (lease->options[i].len) {
				switch (
				    ip->client->config->default_actions[i]) {
				case ACTION_DEFAULT:
					dp = lease->options[i].data;
					len = lease->options[i].len;
					break;
				case ACTION_SUPERSEDE:
supersede:
					dp = ip->client->
						config->defaults[i].data;
					len = ip->client->
						config->defaults[i].len;
					break;
				case ACTION_PREPEND:
					len = ip->client->
					    config->defaults[i].len +
					    lease->options[i].len;
					if (len >= sizeof(dbuf)) {
						warning("no space to %s %s",
						    "prepend option",
						    dhcp_options[i].name);
						goto supersede;
					}
					dp = dbuf;
					memcpy(dp,
						ip->client->
						config->defaults[i].data,
						ip->client->
						config->defaults[i].len);
					memcpy(dp + ip->client->
						config->defaults[i].len,
						lease->options[i].data,
						lease->options[i].len);
					dp[len] = '\0';
					break;
				case ACTION_APPEND:
					len = ip->client->
					    config->defaults[i].len +
					    lease->options[i].len + 1;
					if (len > sizeof(dbuf)) {
						warning("no space to %s %s",
						    "append option",
						    dhcp_options[i].name);
						goto supersede;
					}
					dp = dbuf;
					memcpy(dp,
						lease->options[i].data,
						lease->options[i].len);
					memcpy(dp + lease->options[i].len,
						ip->client->
						config->defaults[i].data,
						ip->client->
						config->defaults[i].len);
					dp[len-1] = '\0';
				}
			} else {
				dp = ip->client->
					config->defaults[i].data;
				len = ip->client->
					config->defaults[i].len;
			}
		} else if (lease->options[i].len) {
			len = lease->options[i].len;
			dp = lease->options[i].data;
		} else {
			len = 0;
		}
#if 0
		if (len) {
			char name[256];

			if (dhcp_option_ev_name(name, sizeof(name),
			    &dhcp_options[i]))
				script_set_env(ip->client, prefix, name,
				    pretty_print_option(i, dp, len, 0, 0));
		}
#endif
	}
#if 0
	snprintf(tbuf, sizeof(tbuf), "%d", (int)lease->expiry);
	script_set_env(ip->client, prefix, "expiry", tbuf);
#endif
}

int
dhcp_option_ev_name(char *buf, size_t buflen, struct dhcp_option *option)
{
	int i;

	for (i = 0; option->name[i]; i++) {
		if (i + 1 == buflen)
			return 0;
		if (option->name[i] == '-')
			buf[i] = '_';
		else
			buf[i] = option->name[i];
	}

	buf[i] = 0;
	return 1;
}

#if 0
void
go_daemon(void)
{
	static int state = 0;

	if (no_daemon || state)
		return;

	state = 1;

	/* Stop logging to stderr... */
	log_perror = 0;

	if (daemon(1, 0) == -1)
		error("daemon");

	/* we are chrooted, daemon(3) fails to open /dev/null */
	if (nullfd != -1) {
		dup2(nullfd, STDIN_FILENO);
		dup2(nullfd, STDOUT_FILENO);
		dup2(nullfd, STDERR_FILENO);
		close(nullfd);
		nullfd = -1;
	}
}
#endif

int
check_option(struct client_lease *l, int option)
{
	char *opbuf;
	char *sbuf;

	/* we use this, since this is what gets passed to dhclient-script */

	opbuf = pretty_print_option(option, l->options[option].data,
	    l->options[option].len, 0, 0);

	sbuf = option_as_string(option, l->options[option].data,
	    l->options[option].len);

	switch (option) {
	case DHO_SUBNET_MASK:
		if (l->options[option].len != (int)sizeof(ULONG))
		{
			warning("Invalid IP address length in option(%d): %d", option, l->options[option].len);
			return (0);
		}
		if (!ipv4addrs(opbuf))
		{
			warning("Invalid IP address in option(%d): %s", option, opbuf);
			return (0);
		}
		return (1);
	case DHO_ROUTERS:
		if (l->options[option].len % (int)sizeof(ULONG))
		{
			warning("Invalid IP address list length in option(%d): %d", option, l->options[option].len);
			return (0);
		}
		if (!ipv4addrs(opbuf))
		{
			warning("Invalid IP address in option(%d): %s", option, opbuf);
			return (0);
		}
		return (1);
	case DHO_TIME_SERVERS:
	case DHO_NAME_SERVERS:
	case DHO_DOMAIN_NAME_SERVERS:
	case DHO_LOG_SERVERS:
	case DHO_COOKIE_SERVERS:
	case DHO_LPR_SERVERS:
	case DHO_IMPRESS_SERVERS:
	case DHO_RESOURCE_LOCATION_SERVERS:
	case DHO_SWAP_SERVER:
	case DHO_BROADCAST_ADDRESS:
	case DHO_NIS_SERVERS:
	case DHO_NTP_SERVERS:
	case DHO_NETBIOS_NAME_SERVERS:
	case DHO_NETBIOS_DD_SERVER:
	case DHO_FONT_SERVERS:
	case DHO_DHCP_SERVER_IDENTIFIER:
		if (!ipv4addrs(opbuf)) {
                        warning("Invalid IP address in option(%d): %s", option, opbuf);
			return (0);
		}
		return (1)  ;
	case DHO_HOST_NAME:
	case DHO_DOMAIN_NAME:
	case DHO_NIS_DOMAIN:
		if (!res_hnok(sbuf))
			warning("Bogus Host Name option %d: %s (%s)", option,
			    sbuf, opbuf);
		return (1);
	case DHO_PAD:
	case DHO_TIME_OFFSET:
	case DHO_BOOT_SIZE:
	case DHO_MERIT_DUMP:
	case DHO_ROOT_PATH:
	case DHO_EXTENSIONS_PATH:
	case DHO_IP_FORWARDING:
	case DHO_NON_LOCAL_SOURCE_ROUTING:
	case DHO_POLICY_FILTER:
	case DHO_MAX_DGRAM_REASSEMBLY:
	case DHO_DEFAULT_IP_TTL:
	case DHO_PATH_MTU_AGING_TIMEOUT:
	case DHO_PATH_MTU_PLATEAU_TABLE:
	case DHO_INTERFACE_MTU:
	case DHO_ALL_SUBNETS_LOCAL:
	case DHO_PERFORM_MASK_DISCOVERY:
	case DHO_MASK_SUPPLIER:
	case DHO_ROUTER_DISCOVERY:
	case DHO_ROUTER_SOLICITATION_ADDRESS:
	case DHO_STATIC_ROUTES:
	case DHO_TRAILER_ENCAPSULATION:
	case DHO_ARP_CACHE_TIMEOUT:
	case DHO_IEEE802_3_ENCAPSULATION:
	case DHO_DEFAULT_TCP_TTL:
	case DHO_TCP_KEEPALIVE_INTERVAL:
	case DHO_TCP_KEEPALIVE_GARBAGE:
	case DHO_VENDOR_ENCAPSULATED_OPTIONS:
	case DHO_NETBIOS_NODE_TYPE:
	case DHO_NETBIOS_SCOPE:
	case DHO_X_DISPLAY_MANAGER:
	case DHO_DHCP_REQUESTED_ADDRESS:
	case DHO_DHCP_LEASE_TIME:
	case DHO_DHCP_OPTION_OVERLOAD:
	case DHO_DHCP_MESSAGE_TYPE:
	case DHO_DHCP_PARAMETER_REQUEST_LIST:
	case DHO_DHCP_MESSAGE:
	case DHO_DHCP_MAX_MESSAGE_SIZE:
	case DHO_DHCP_RENEWAL_TIME:
	case DHO_DHCP_REBINDING_TIME:
	case DHO_DHCP_CLASS_IDENTIFIER:
	case DHO_DHCP_CLIENT_IDENTIFIER:
	case DHO_DHCP_USER_CLASS_ID:
	case DHO_END:
		return (1);
	default:
		warning("unknown dhcp option value 0x%x", option);
		return (unknown_ok);
	}
}

int
res_hnok(const char *dn)
{
	int pch = PERIOD, ch = *dn++;

	while (ch != '\0') {
		int nch = *dn++;

		if (periodchar(ch)) {
			;
		} else if (periodchar(pch)) {
			if (!borderchar(ch))
				return (0);
		} else if (periodchar(nch) || nch == '\0') {
			if (!borderchar(ch))
				return (0);
		} else {
			if (!middlechar(ch))
				return (0);
		}
		pch = ch, ch = nch;
	}
	return (1);
}

/* Does buf consist only of dotted decimal ipv4 addrs?
 * return how many if so,
 * otherwise, return 0
 */
int
ipv4addrs(char * buf)
{
    char *tmp;
    struct in_addr jnk;
    int i = 0;

    note("Input: %s", buf);

    do {
        tmp = strtok(buf, " ");
        note("got %s", tmp);
		if( tmp && inet_aton(tmp, &jnk) ) i++;
        buf = NULL;
    } while( tmp );

    return (i);
}


char *
option_as_string(unsigned int code, unsigned char *data, int len)
{
	static char optbuf[32768]; /* XXX */
	char *op = optbuf;
	int opleft = sizeof(optbuf);
	unsigned char *dp = data;

	if (code > 255)
		error("option_as_string: bad code %d", code);

	for (; dp < data + len; dp++) {
		if (!isascii(*dp) || !isprint(*dp)) {
			if (dp + 1 != data + len || *dp != 0) {
				_snprintf(op, opleft, "\\%03o", *dp);
				op += 4;
				opleft -= 4;
			}
		} else if (*dp == '"' || *dp == '\'' || *dp == '$' ||
		    *dp == '`' || *dp == '\\') {
			*op++ = '\\';
			*op++ = *dp;
			opleft -= 2;
		} else {
			*op++ = *dp;
			opleft--;
		}
	}
	if (opleft < 1)
		goto toobig;
	*op = 0;
	return optbuf;
toobig:
	warning("dhcp option too large");
	return "<error>";
}

