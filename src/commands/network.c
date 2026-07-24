#include "zerin.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

// Convert a TCP state code to a human-readable string.
static const char *tcp_state_str(DWORD state) {
    switch (state) {
        case MIB_TCP_STATE_CLOSED:      return "CLOSED";
        case MIB_TCP_STATE_LISTEN:      return "LISTEN";
        case MIB_TCP_STATE_SYN_SENT:    return "SYN_SENT";
        case MIB_TCP_STATE_SYN_RCVD:    return "SYN_RCVD";
        case MIB_TCP_STATE_ESTAB:       return "ESTABLISHED";
        case MIB_TCP_STATE_FIN_WAIT1:   return "FIN_WAIT1";
        case MIB_TCP_STATE_FIN_WAIT2:   return "FIN_WAIT2";
        case MIB_TCP_STATE_CLOSE_WAIT:  return "CLOSE_WAIT";
        case MIB_TCP_STATE_CLOSING:     return "CLOSING";
        case MIB_TCP_STATE_LAST_ACK:    return "LAST_ACK";
        case MIB_TCP_STATE_TIME_WAIT:   return "TIME_WAIT";
        case MIB_TCP_STATE_DELETE_TCB:  return "DELETE_TCB";
        default: return "UNKNOWN";
    }
}

// Format an IPv4 address from a DWORD (network byte order).
static void format_ipv4(DWORD addr, char *buf, size_t buflen) {
    unsigned char *b = (unsigned char *)&addr;
    snprintf(buf, buflen, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

int cmd_netstat(const task_t *task, task_result_t *result, char *cwd) {
    PMIB_TCPTABLE2 tcp_table = NULL;
    PMIB_UDPTABLE_OWNER_PID udp_table = NULL;
    ULONG tcp_size = 0;
    ULONG udp_size = 0;
    size_t cap = 16384;
    size_t len = 0;
    char *output = NULL;
    DWORD i;

    (void)task; (void)cwd;

    output = (char *)malloc(cap);
    if (!output) return -1;

    len += snprintf(output + len, cap - len,
                    "%-6s %-22s %-22s %-13s %s\n",
                    "PROTO", "LOCAL", "REMOTE", "STATE", "PID");
    len += snprintf(output + len, cap - len,
                    "------ ---------------------- ---------------------- ------------- -----\n");

    // TCP connections
    GetTcpTable2(NULL, &tcp_size, FALSE);
    if (tcp_size > 0) {
        tcp_table = (PMIB_TCPTABLE2)malloc(tcp_size);
        if (tcp_table && GetTcpTable2(tcp_table, &tcp_size, TRUE) == NO_ERROR) {
            for (i = 0; i < tcp_table->dwNumEntries; i++) {
                MIB_TCPROW2 *row = &tcp_table->table[i];
                char local_ip[32], remote_ip[32];
                char local_str[40], remote_str[40];

                format_ipv4(row->dwLocalAddr, local_ip, sizeof(local_ip));
                format_ipv4(row->dwRemoteAddr, remote_ip, sizeof(remote_ip));
                snprintf(local_str, sizeof(local_str), "%s:%u",
                         local_ip, ntohs((u_short)row->dwLocalPort));
                snprintf(remote_str, sizeof(remote_str), "%s:%u",
                         remote_ip, ntohs((u_short)row->dwRemotePort));

                if (len + 256 >= cap) {
                    cap *= 2;
                    char *new_out = (char *)realloc(output, cap);
                    if (!new_out) break;
                    output = new_out;
                }

                len += snprintf(output + len, cap - len,
                                "%-6s %-22s %-22s %-13s %lu\n",
                                "TCP", local_str, remote_str,
                                tcp_state_str(row->dwState),
                                (unsigned long)row->dwOwningPid);
            }
        }
        if (tcp_table) free(tcp_table);
    }

    // UDP listeners
    GetExtendedUdpTable(NULL, &udp_size, FALSE, AF_INET,
                        UDP_TABLE_OWNER_PID, 0);
    if (udp_size > 0) {
        udp_table = (PMIB_UDPTABLE_OWNER_PID)malloc(udp_size);
        if (udp_table && GetExtendedUdpTable(udp_table, &udp_size, TRUE,
                                              AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
            for (i = 0; i < udp_table->dwNumEntries; i++) {
                MIB_UDPROW_OWNER_PID *row = &udp_table->table[i];
                char local_ip[32], local_str[40];

                format_ipv4(row->dwLocalAddr, local_ip, sizeof(local_ip));
                snprintf(local_str, sizeof(local_str), "%s:%u",
                         local_ip, ntohs((u_short)row->dwLocalPort));

                if (len + 256 >= cap) {
                    cap *= 2;
                    char *new_out = (char *)realloc(output, cap);
                    if (!new_out) break;
                    output = new_out;
                }

                len += snprintf(output + len, cap - len,
                                "%-6s %-22s %-22s %-13s %lu\n",
                                "UDP", local_str, "*:*", "",
                                (unsigned long)row->dwOwningPid);
            }
        }
        if (udp_table) free(udp_table);
    }

    output[len] = '\0';
    result->success = true;
    result->output = output;
    return 0;
}

int cmd_ifconfig(const task_t *task, task_result_t *result, char *cwd) {
    ULONG buf_len = 0;
    IP_ADAPTER_INFO *adapters = NULL;
    IP_ADAPTER_INFO *a;
    size_t cap = 8192;
    size_t len = 0;
    char *output = NULL;

    (void)task; (void)cwd;

    // First call to get required buffer size
    GetAdaptersInfo(NULL, &buf_len);
    if (buf_len == 0) {
        result->success = false;
        result->error_message = _strdup("No adapters found");
        return -1;
    }

    adapters = (IP_ADAPTER_INFO *)malloc(buf_len);
    if (!adapters) return -1;

    if (GetAdaptersInfo(adapters, &buf_len) != NO_ERROR) {
        free(adapters);
        result->success = false;
        result->error_message = _strdup("GetAdaptersInfo failed");
        return -1;
    }

    output = (char *)malloc(cap);
    if (!output) { free(adapters); return -1; }

    for (a = adapters; a != NULL; a = a->Next) {
        IP_ADDR_STRING *ip;

        if (len + 1024 >= cap) {
            cap *= 2;
            char *new_out = (char *)realloc(output, cap);
            if (!new_out) break;
            output = new_out;
        }

        len += snprintf(output + len, cap - len,
                        "\n--- %s ---\n", a->Description);
        len += snprintf(output + len, cap - len,
                        "  Adapter: %s\n", a->AdapterName);

        // MAC address
        if (a->AddressLength > 0) {
            UINT i;
            len += snprintf(output + len, cap - len, "  MAC: ");
            for (i = 0; i < a->AddressLength; i++) {
                len += snprintf(output + len, cap - len,
                                "%02X%s", a->Address[i],
                                i < a->AddressLength - 1 ? ":" : "");
            }
            len += snprintf(output + len, cap - len, "\n");
        }

        // IP addresses (linked list)
        for (ip = &a->IpAddressList; ip != NULL; ip = ip->Next) {
            if (strcmp(ip->IpAddress.String, "0.0.0.0") != 0) {
                len += snprintf(output + len, cap - len,
                                "  IPv4: %s\n", ip->IpAddress.String);
                len += snprintf(output + len, cap - len,
                                "  Mask: %s\n", ip->IpMask.String);
            }
        }

        // Gateway
        if (strcmp(a->GatewayList.IpAddress.String, "0.0.0.0") != 0) {
            len += snprintf(output + len, cap - len,
                            "  Gateway: %s\n", a->GatewayList.IpAddress.String);
        }

        // DHCP
        if (a->DhcpEnabled) {
            len += snprintf(output + len, cap - len,
                            "  DHCP: %s\n", a->DhcpServer.IpAddress.String);
        }
    }

    free(adapters);
    output[len] = '\0';
    result->success = true;
    result->output = output;
    return 0;
}

#endif // _WIN32
