/* Test-only shim (ADR-014): exposes http_server.c's static process_request through a loopback TCP pair. Not in Makefile.am. */
#define wait_for_http_request shim_orig_wait_for_http_request
#include "http_server.c"
#undef wait_for_http_request

#include <arpa/inet.h>
#include <sys/socket.h>

/* Feeds `req` (at most 1023 bytes, what the C reads) to process_request over a loopback TCP pair.
 * Returns process_request's result (0 ok, -1 rejected), or -2 when the socket setup fails.
 * `id_out` gets the saml_session_id array (it is written even when the id is then rejected),
 * `resp_out` gets the bytes process_request wrote to the browser. Both are zero padded. */
int shim_process_request(const unsigned char *req, size_t req_len,
                         unsigned char *id_out, size_t id_len,
                         unsigned char *resp_out, size_t resp_len)
{
	char id[MAX_SAML_SESSION_ID_LENGTH + 1];
	unsigned char buf[4096];
	struct sockaddr_in a;
	socklen_t al = sizeof(a);
	int srv, cli, acc, result;
	size_t got = 0;
	ssize_t n;

	memset(id, 0, sizeof(id));
	memset(id_out, 0, id_len);
	memset(resp_out, 0, resp_len);
	if (req_len > 1023)
		req_len = 1023;

	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	srv = socket(AF_INET, SOCK_STREAM, 0);
	cli = socket(AF_INET, SOCK_STREAM, 0);
	if (srv < 0 || cli < 0 || bind(srv, (struct sockaddr *)&a, sizeof(a)) < 0 ||
	    listen(srv, 1) < 0 || getsockname(srv, (struct sockaddr *)&a, &al) < 0 ||
	    connect(cli, (struct sockaddr *)&a, sizeof(a)) < 0 ||
	    (acc = accept(srv, NULL, NULL)) < 0) {
		if (srv >= 0) close(srv);
		if (cli >= 0) close(cli);
		return -2;
	}
	if (req_len > 0 && write(cli, req, req_len) != (ssize_t)req_len)
		result = -2;
	else {
		shutdown(cli, SHUT_WR);
		result = process_request(acc, id);
	}
	close(acc);
	while (got < sizeof(buf) && (n = read(cli, buf + got, sizeof(buf) - got)) > 0)
		got += n;
	close(cli);
	close(srv);

	memcpy(id_out, id, id_len < sizeof(id) ? id_len : sizeof(id));
	memcpy(resp_out, buf, got < resp_len ? got : resp_len);
	return result;
}
