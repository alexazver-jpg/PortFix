// PortFix v1.0 - checks TCP ports 5984, 5995, 5063, 50063 and opens them if closed.
// Windows 10/11, console application. Needs administrator rights to change firewall.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>

#pragma comment(lib, "ws2_32.lib")

static const unsigned short PORTS[] = {5984, 5995, 5063, 50063};
#define PORT_COUNT (sizeof(PORTS)/sizeof(PORTS[0]))

// ---------- check if TCP port accepts connections on localhost ----------
static int is_port_open(unsigned short port) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;
    u_long mode = 1;
    ioctlsocket(s, FIONBIO, &mode);              // non-blocking
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    connect(s, (struct sockaddr*)&addr, sizeof(addr));
    fd_set wfds; FD_ZERO(&wfds); FD_SET(s, &wfds);
    struct timeval tv; tv.tv_sec = 1; tv.tv_usec = 0;
    int r = select(0, NULL, &wfds, NULL, &tv);   // 1 sec timeout
    int ok = (r == 1) && !getpeername(s, (struct sockaddr*)&addr, (int[]){sizeof(addr)});
    closesocket(s);
    return ok;
}

// ---------- simple listener: keeps the port "open" ----------
struct ListenArg { unsigned short port; SOCKET sock; };

static DWORD WINAPI listen_thread(LPVOID p) {
    struct ListenArg *a = (struct ListenArg*)p;
    for (;;) {
        SOCKET c = accept(a->sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        const char *msg = "Port is open\r\n";
        send(c, msg, (int)strlen(msg), 0);
        closesocket(c);
    }
    return 0;
}

static SOCKET start_listener(unsigned short port) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    BOOL yes = TRUE;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (char*)&yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) != 0 ||
        listen(s, SOMAXCONN) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    struct ListenArg *a = malloc(sizeof(struct ListenArg));
    a->port = port; a->sock = s;
    CreateThread(NULL, 0, listen_thread, a, 0, NULL);
    return s;
}

// ---------- firewall rule via netsh ----------
static void add_firewall_rule(unsigned short port) {
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
        "netsh advfirewall firewall add rule name=\"PortFix %u\" dir=in action=allow protocol=TCP localport=%u >nul 2>&1",
        port, port);
    system(cmd);
}

// ---------- check admin rights ----------
static int is_admin(void) {
    HANDLE tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return 0;
    TOKEN_ELEVATION elev; DWORD len;
    BOOL elevated = FALSE;
    if (GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &len))
        elevated = elev.TokenIsElevated;
    CloseHandle(tok);
    return elevated ? 1 : 0;
}

int main(void) {
    printf("==============================================\n");
    printf("  PortFix v1.0  (Windows 10/11)\n");
    printf("  Ports: 5984, 5995, 5063, 50063\n");
    printf("==============================================\n\n");

    int admin = is_admin();
    if (!admin)
        printf("[!] Program is NOT running as administrator.\n"
               "    Firewall rules will not be changed (run as admin for that).\n\n");

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        printf("WSAStartup failed.\n");
        system("pause");
        return 1;
    }

    int opened = 0, already = 0, failed = 0;
    SOCKET listeners[PORT_COUNT];

    for (size_t i = 0; i < PORT_COUNT; i++) {
        unsigned short p = PORTS[i];
        printf("Port %-5u ... ", p);
        if (is_port_open(p)) {
            printf("OPEN (already available)\n");
            already++;
            listeners[i] = INVALID_SOCKET;
            continue;
        }
        printf("CLOSED -> opening: ");
        if (admin) { add_firewall_rule(p); printf("firewall rule added, "); }
        listeners[i] = start_listener(p);
        if (listeners[i] != INVALID_SOCKET) {
            printf("listener started.\n");
            opened++;
        } else {
            printf("FAILED (error %d)\n", WSAGetLastError());
            failed++;
        }
    }

    printf("\n==============================================\n");
    printf("Done. Opened: %d, already open: %d, failed: %d\n", opened, already, failed);
    printf("Keep this window open while the ports must stay open.\n");
    printf("==============================================\n");

    system("pause");
    WSACleanup();
    return failed ? 2 : 0;
}
