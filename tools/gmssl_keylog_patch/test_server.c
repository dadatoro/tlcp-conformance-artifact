#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <gmssl/tls.h>
#include <gmssl/error.h>

void keylog_callback(const void *arg, const uint8_t *client_random, const uint8_t *master_secret)
{
    FILE *fp = (FILE *)arg;
    if (!fp) return;

    fprintf(fp, "CLIENT_RANDOM ");
    for (int i = 0; i < 32; i++) {
        fprintf(fp, "%02x", client_random[i]);
    }
    fprintf(fp, " ");
    for (int i = 0; i < 48; i++) {
        fprintf(fp, "%02x", master_secret[i]);
    }
    fprintf(fp, "\n");
    fflush(fp);
}

int main(int argc, char *argv[])
{
    int ret = -1;
    TLS_CTX ctx;
    TLS_CONNECT conn;
    tls_socket_t server_sock = -1;
    tls_socket_t client_sock = -1;
    struct sockaddr_in server_addr;
    struct sockaddr_in client_addr;
    FILE *keylog_file = NULL;

    const char *chain_file = "tlcp_chain.pem";
    const char *sign_key_file = "SM2_sign_key.pem";
    const char *enc_key_file = "SM2_enc_key.pem";
    const char *keylog_path = "gmssl_keylog.txt";
    int port = 4433;

    if (argc > 1) {
        keylog_path = argv[1];
    }

    printf("[+] Opening keylog file: %s\n", keylog_path);
    keylog_file = fopen(keylog_path, "w");
    if (!keylog_file) {
        perror("fopen keylog file");
        goto end;
    }

    printf("[+] Initializing TLCP server context\n");
    memset(&ctx, 0, sizeof(ctx));
    if (tls_ctx_init(&ctx, TLS_protocol_tlcp, TLS_server_mode) != 1) {
        fprintf(stderr, "tls_ctx_init failed\n");
        error_print();
        goto end;
    }

    printf("[+] Loading certificates and keys\n");
    printf("    Chain file: %s\n", chain_file);
    printf("    Sign key: %s\n", sign_key_file);
    printf("    Enc key: %s\n", enc_key_file);

    if (tls_ctx_set_tlcp_server_certificate_and_keys(&ctx,
        chain_file, sign_key_file, "1234",
        enc_key_file, "1234") != 1) {
        fprintf(stderr, "tls_ctx_set_tlcp_server_certificate_and_keys failed\n");
        error_print();
        goto end;
    }

    printf("[+] Setting keylog callback\n");
    tls_ctx_set_keylog_callback(&ctx, keylog_callback, keylog_file);

    printf("[+] Creating server socket\n");
    if (tls_socket_create(&server_sock, AF_INET, SOCK_STREAM, 0) != 1) {
        fprintf(stderr, "tls_socket_create failed\n");
        error_print();
        goto end;
    }

    printf("[+] Binding to 0.0.0.0:%d\n", port);
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(port);

    if (tls_socket_bind(server_sock, &server_addr) != 1) {
        fprintf(stderr, "tls_socket_bind failed\n");
        error_print();
        goto end;
    }

    printf("[+] Listening on port %d\n", port);
    if (tls_socket_listen(server_sock, 5) != 1) {
        fprintf(stderr, "tls_socket_listen failed\n");
        error_print();
        goto end;
    }

    printf("[+] Waiting for client connection...\n");
    memset(&client_addr, 0, sizeof(client_addr));
    if (tls_socket_accept(server_sock, &client_addr, &client_sock) != 1) {
        fprintf(stderr, "tls_socket_accept failed\n");
        error_print();
        goto end;
    }

    printf("[+] Client connected from %s:%d\n",
        inet_ntoa(client_addr.sin_addr), ntohs(client_addr.sin_port));
    printf("[+] Starting TLCP handshake\n");

    memset(&conn, 0, sizeof(conn));
    if (tls_init(&conn, &ctx) != 1) {
        fprintf(stderr, "tls_init failed\n");
        error_print();
        goto end;
    }

    if (tls_set_socket(&conn, client_sock) != 1) {
        fprintf(stderr, "tls_set_socket failed\n");
        error_print();
        goto end;
    }

    if (tls_do_handshake(&conn) != 1) {
        fprintf(stderr, "tls_do_handshake failed\n");
        error_print();
        goto end;
    }

    printf("[+] TLCP handshake completed successfully\n");

    uint8_t buf[1024];
    size_t len;

    printf("[+] Waiting for data from client...\n");
    if (tls_recv(&conn, buf, sizeof(buf), &len) != 1) {
        fprintf(stderr, "tls_recv failed\n");
        error_print();
        goto end;
    }

    printf("[+] Received %zu bytes from client\n", len);
    if (len > 0 && len < sizeof(buf)) {
        buf[len] = 0;
        printf("[+] Data: %s\n", (char *)buf);
    }

    printf("[+] Echoing data back to client\n");
    if (tls_send(&conn, buf, len, &len) != 1) {
        fprintf(stderr, "tls_send failed\n");
        error_print();
        goto end;
    }

    printf("[+] Test completed successfully\n");
    ret = 0;

end:
    if (keylog_file) {
        fclose(keylog_file);
        printf("[+] Keylog file closed: %s\n", keylog_path);
    }

    tls_cleanup(&conn);

    if (client_sock >= 0) {
        tls_socket_close(client_sock);
    }
    if (server_sock >= 0) {
        tls_socket_close(server_sock);
    }

    return ret;
}
