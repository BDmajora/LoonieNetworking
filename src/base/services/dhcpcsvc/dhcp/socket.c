#include <rosdhcp.h>
#include <ws2ipdef.h>
#include "frame.h"

SOCKET ServerSocket;

void SocketInit() {
    ServerSocket = socket( AF_INET, SOCK_DGRAM, 0 );
}

static SOCKET UnaddressedSocket = INVALID_SOCKET;

/* The service handles all adapters on its one thread, so the socket needs no lock */
static SOCKET unaddressed_socket(void)
{
    BOOL On = TRUE;

    if (UnaddressedSocket != INVALID_SOCKET)
        return UnaddressedSocket;
    UnaddressedSocket = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (UnaddressedSocket == INVALID_SOCKET)
        return INVALID_SOCKET;
    if (setsockopt(UnaddressedSocket, IPPROTO_IP, IP_HDRINCL, (const char *)&On, sizeof(On)) == SOCKET_ERROR ||
        setsockopt(UnaddressedSocket, SOL_SOCKET, SO_BROADCAST, (const char *)&On, sizeof(On)) == SOCKET_ERROR)
    {
        note("the raw DHCP socket failed: %d", WSAGetLastError());
        closesocket(UnaddressedSocket);
        UnaddressedSocket = INVALID_SOCKET;
    }
    return UnaddressedSocket;
}

ssize_t send_packet( struct interface_info *ip,
                     struct dhcp_packet *p,
                     size_t size,
                     struct in_addr addr,
                     struct sockaddr_in *broadcast,
                     struct hardware *hardware ) {
    PDHCP_ADAPTER Adapter = CONTAINING_RECORD(ip, DHCP_ADAPTER, DhclientInfo);
    DWORD InterfaceIndex = htonl(Adapter->IfMib.dwIndex);
    unsigned char frame[DHCP_FRAME_HEADER + sizeof(struct dhcp_packet)];
    SOCKET s = ip->wfdesc;
    const char *data = (const char *)p;
    int result;

    if (size > INT_MAX)
        return WSAEMSGSIZE;

    if (dhcp_needs_unaddressed(p, size, &broadcast->sin_addr) && unaddressed_socket() != INVALID_SOCKET)
    {
        size_t length = dhcp_build_unaddressed(frame, sizeof(frame), p, size, LOCAL_PORT, ntohs(broadcast->sin_port),
                                               (unsigned short)dhcp_random());

        if (length)
        {
            s = UnaddressedSocket;
            size = length;
            data = (const char *)frame;
        }
    }

    if (setsockopt(s, IPPROTO_IP, IP_UNICAST_IF,
                   (const char *)&InterfaceIndex, sizeof(InterfaceIndex)) == SOCKET_ERROR)
    {
        int error = WSAGetLastError();
        note("IP_UNICAST_IF on %s (index %lu) failed: %d",
             ip->name, Adapter->IfMib.dwIndex, error);
        WSASetLastError(error);
        return SOCKET_ERROR;
    }

    result =
        sendto( s, data, (int)size, 0,
                (struct sockaddr *)broadcast, sizeof(*broadcast) );

    if (result < 0) {
        int error = WSAGetLastError();
        note ("send_packet on %s failed: %d", ip->name, error);
        if (error == WSAENETUNREACH)
            note ("send_packet: please consult README file%s",
                  " regarding broadcast address.");
        WSASetLastError(error);
    }

    return result;
}

ssize_t receive_packet(struct interface_info *ip,
                       unsigned char *packet_data,
                       size_t packet_len,
                       struct sockaddr_in *dest,
                       struct hardware *hardware ) {
    int recv_addr_size = sizeof(*dest);
    int result;

    if (packet_len > INT_MAX)
        return WSAEMSGSIZE;

    result =
        recvfrom (ip -> rfdesc, (char *)packet_data, (int)packet_len, 0,
                  (struct sockaddr *)dest, &recv_addr_size );
    return result;
}
