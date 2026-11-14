/* gmssl_keylog_client.c —— GmSSL 3.1.1（已打 keylog 回调补丁）作为 TLCP 客户端连一次，
 * 测补丁的**客户端**路径（tlcp_do_connect），keylog 写到 argv[2]。
 *   gmssl_keylog_client <port> <keylog>
 * 不设 CA：GmSSL 3.1.1 链校验会拒绝 RFC5280 合法的空 BasicConstraints（已知缺陷），
 * 这里只关心密钥导出，不关心证书校验。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <gmssl/tls.h>
#include <gmssl/error.h>

static void cb(const void *arg, const uint8_t *cr, const uint8_t *ms)
{
	FILE *fp = (FILE *)arg;
	fprintf(fp, "CLIENT_RANDOM ");
	for (int i = 0; i < 32; i++) fprintf(fp, "%02x", cr[i]);
	fprintf(fp, " ");
	for (int i = 0; i < 48; i++) fprintf(fp, "%02x", ms[i]);
	fprintf(fp, "\n");
	fflush(fp);
}

int main(int argc, char **argv)
{
	TLS_CTX ctx; TLS_CONNECT conn; tls_socket_t s; struct sockaddr_in a;
	int suites[] = { TLS_cipher_ecc_sm4_cbc_sm3 };
	uint8_t buf[512]; size_t n;
	if (argc != 3) return 2;
	FILE *fp = fopen(argv[2], "w");
	memset(&ctx, 0, sizeof(ctx)); memset(&conn, 0, sizeof(conn));
	if (tls_ctx_init(&ctx, TLS_protocol_tlcp, TLS_client_mode) != 1
		|| tls_ctx_set_cipher_suites(&ctx, suites, 1) != 1) { error_print(); return 1; }
	tls_ctx_set_keylog_callback(&ctx, cb, fp);
	memset(&a, 0, sizeof(a)); a.sin_family = AF_INET;
	a.sin_addr.s_addr = inet_addr("127.0.0.1"); a.sin_port = htons(atoi(argv[1]));
	if (tls_socket_create(&s, AF_INET, SOCK_STREAM, 0) != 1
		|| tls_socket_connect(s, &a) != 1) { error_print(); return 1; }
	if (tls_init(&conn, &ctx) != 1 || tls_set_socket(&conn, s) != 1
		|| tls_do_handshake(&conn) != 1) { puts("HANDSHAKE_FAIL"); error_print(); return 1; }
	tls_send(&conn, (const uint8_t *)"GET / HTTP/1.0\r\n\r\n", 18, &n);
	tls_recv(&conn, buf, sizeof(buf), &n);
	puts("CLIENT_OK");
	fclose(fp); tls_cleanup(&conn); tls_socket_close(s);
	return 0;
}
