/* Test-only shim (ADR-014): exposes http.c's static pure helpers. Not in Makefile.am.
 * TLS I/O, read_password, ssl_connect and ipv4_add_split_vpn_route are replaced by in-memory
 * fakes so the request/response logic runs without a socket. */
#include "http.h"
#include "xml.h"
#include "ssl.h"
#include "ipv4.h"
#include "userinput.h"
#include "log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- fakes ---- */
static const unsigned char *sh_in;   /* scripted server bytes */
static size_t sh_in_len, sh_in_pos;
static size_t sh_chunk;              /* max bytes per read; 0 = unlimited */
static int sh_nul_split;             /* 1: a NUL in sh_in ends one response */
static unsigned char sh_wr[131072]; /* captured requests */
static size_t sh_wr_len;
static char sh_otp_reply[128];
static char sh_prompt[256];
static char sh_routes[8192];

static int fake_read(SSL *s, uint8_t *buf, int n)
{
	size_t avail, m;

	(void) s;
	if (sh_in_pos >= sh_in_len)
		return ERR_TLS_CLOSED;
	avail = sh_in_len - sh_in_pos;
	if (sh_nul_split) {
		const unsigned char *z = memchr(sh_in + sh_in_pos, 0, avail);

		if (z == sh_in + sh_in_pos) {  /* separator: consume, then EOF for this response */
			sh_in_pos++;
			return ERR_TLS_CLOSED;
		}
		if (z)
			avail = z - (sh_in + sh_in_pos);
	}
	m = avail < (size_t) n ? avail : (size_t) n;
	if (sh_chunk && m > sh_chunk)
		m = sh_chunk;
	memcpy(buf, sh_in + sh_in_pos, m);
	sh_in_pos += m;
	return (int) m;
}

static int fake_write(SSL *s, const uint8_t *buf, int n)
{
	(void) s;
	if (sh_wr_len + n + 1 <= sizeof(sh_wr)) {
		memcpy(sh_wr + sh_wr_len, buf, n);
		sh_wr_len += n;
		sh_wr[sh_wr_len++] = 0;   /* NUL ends each request */
	}
	return n;
}

static int fake_ssl_connect(struct tunnel *t) { (void) t; return 0; }

static void fake_read_password(const char *pinentry, const char *hint,
                               const char *prompt, char *pass, size_t len)
{
	(void) pinentry; (void) hint;
	snprintf(sh_prompt, sizeof(sh_prompt), "%s", prompt);
	snprintf(pass, len + 1, "%s", sh_otp_reply);
}

static int fake_add_route(struct tunnel *t, char *dest, char *mask, char *gw)
{
	size_t l = strlen(sh_routes);

	(void) t;
	snprintf(sh_routes + l, sizeof(sh_routes) - l, "%s/%s/%s\n", dest, mask,
	         gw ? gw : "(null)");
	return 0;
}

#define safe_ssl_read fake_read
#define safe_ssl_write fake_write
#define ssl_connect fake_ssl_connect
#define read_password fake_read_password
#define ipv4_add_split_vpn_route fake_add_route
#define url_encode shim_orig_url_encode
#define http_send shim_orig_http_send
#define http_receive shim_orig_http_receive
#define auth_set_cookie shim_orig_auth_set_cookie
int shim_orig_auth_set_cookie(struct tunnel *tunnel, const char *line);
#define auth_log_in shim_orig_auth_log_in
#define auth_log_out shim_orig_auth_log_out
#define auth_request_vpn_allocation shim_orig_auth_request_vpn_allocation
#define auth_get_config shim_orig_auth_get_config
#include "http.c"
#undef url_encode
#undef http_send
#undef http_receive
#undef auth_set_cookie
#undef auth_log_in
#undef auth_log_out
#undef auth_request_vpn_allocation
#undef auth_get_config
#undef safe_ssl_read
#undef safe_ssl_write
#undef ssl_connect
#undef read_password
#undef ipv4_add_split_vpn_route

static void copy_out(const char *s, unsigned char *out, size_t out_len)
{
	size_t n = strlen(s);

	if (n > out_len)
		n = out_len;
	memcpy(out, s, n);
}

static void reset_fakes(const unsigned char *in, size_t in_len, size_t chunk, int split)
{
	sh_in = in; sh_in_len = in_len; sh_in_pos = 0; sh_chunk = chunk; sh_nul_split = split;
	sh_wr_len = 0; sh_prompt[0] = 0; sh_routes[0] = 0; sh_otp_reply[0] = 0;
}

/* Returns the encoded length. */
int shim_url_encode(const char *s, unsigned char *out, size_t out_len)
{
	char *tmp = malloc(strlen(s) * 3 + 1);
	int n;

	shim_orig_url_encode(tmp, s);
	n = (int) strlen(tmp);
	copy_out(tmp, out, out_len);
	free(tmp);
	return n;
}

/* Offset of the value after `header` in the header block, or -1. res must hold a complete
 * header block ending in an empty line. */
int shim_find_header(const unsigned char *res, size_t res_len, const char *header)
{
	char *b = malloc(res_len + 1);
	const char *r;
	int off;

	memcpy(b, res, res_len);
	b[res_len] = 0;
	r = find_header(b, header, (uint32_t) res_len);
	off = r ? (int) (r - b) : -1;
	free(b);
	return off;
}

int shim_get_value_from_response(const char *buf, const char *key,
                                 unsigned char *out, size_t out_len)
{
	char *tmp = calloc(out_len + 1, 1);
	int ret = get_value_from_response(buf, key, tmp, out_len);

	copy_out(tmp, out, out_len);
	free(tmp);
	return ret;
}

int shim_get_action_url(const char *buf, const char *key,
                        unsigned char *out, size_t out_len)
{
	char *tmp = calloc(out_len + 1, 1);
	int ret = get_action_url(buf, key, tmp, out_len);

	copy_out(tmp, out, out_len);
	free(tmp);
	return ret;
}

/* Returns auth_set_cookie's result; out = tunnel->cookie. line may be NULL. */
int shim_auth_set_cookie(const char *line, unsigned char *out, size_t out_len)
{
	static struct tunnel t;
	int ret;

	memset(&t, 0, sizeof(t));
	ret = shim_orig_auth_set_cookie(&t, line);
	copy_out(t.cookie, out, out_len);
	return ret;
}

/* Feeds `data` (read in pieces of `chunk` bytes, 0 = whole) to http_receive. Returns its code;
 * out = response body buffer; *resp_size = response_size or -1 when no buffer was returned. */
int shim_http_receive(const unsigned char *data, size_t data_len, size_t chunk,
                      unsigned char *out, size_t out_len, int *resp_size)
{
	static struct tunnel t;
	char *res = NULL;
	uint32_t sz = 0;
	int ret;

	reset_fakes(data, data_len, chunk, 0);
	*resp_size = -1;
	ret = shim_orig_http_receive(&t, &res, &sz);
	if (ret == 1 && res) {
		*resp_size = (int) sz;
		copy_out(res, out, out_len);
	}
	free(res);
	return ret;
}

/* Runs auth_log_in against scripted responses (NUL-separated, one per request). Returns its code.
 * out_req = the requests written (NUL-separated); out_prompt = prompt given to read_password;
 * out_cookie = tunnel->cookie. otp_reply is what the "user" types when asked. */
int shim_auth_log_in(const char *username, const char *password, const char *realm,
                     const char *otp, const char *otp_prompt, const char *saml_id,
                     const char *hostcheck, const char *check_vd, int no_ftm_push,
                     const char *otp_reply,
                     const unsigned char *responses, size_t responses_len,
                     unsigned char *out_req, size_t out_req_len,
                     unsigned char *out_prompt, size_t out_prompt_len,
                     unsigned char *out_cookie, size_t out_cookie_len)
{
	static struct tunnel t;
	static struct vpn_config cfg;
	int ret;

	memset(&t, 0, sizeof(t));
	memset(&cfg, 0, sizeof(cfg));
	t.config = &cfg;
	snprintf(cfg.username, sizeof(cfg.username), "%s", username);
	snprintf(cfg.password, sizeof(cfg.password), "%s", password);
	snprintf(cfg.realm, sizeof(cfg.realm), "%s", realm);
	snprintf(cfg.otp, sizeof(cfg.otp), "%s", otp);
	snprintf(cfg.saml_session_id, sizeof(cfg.saml_session_id), "%s", saml_id);
	snprintf(cfg.gateway_host, sizeof(cfg.gateway_host), "%s", "gw.example.com");
	cfg.user_agent = "Mozilla/5.0 SV1";
	cfg.gateway_port = 443;
	cfg.hostcheck = (char *) hostcheck;
	cfg.check_virtual_desktop = (char *) check_vd;
	cfg.otp_prompt = otp_prompt[0] ? (char *) otp_prompt : NULL;
	cfg.no_ftm_push = no_ftm_push;
	reset_fakes(responses, responses_len, 0, 1);
	snprintf(sh_otp_reply, sizeof(sh_otp_reply), "%s", otp_reply);
	ret = shim_orig_auth_log_in(&t);
	if (out_req_len > sh_wr_len)
		out_req_len = sh_wr_len;
	memcpy(out_req, sh_wr, out_req_len);
	copy_out(sh_prompt, out_prompt, out_prompt_len);
	copy_out(t.cookie, out_cookie, out_cookie_len);
	return ret;
}

/* parse_xml_config on a full response; out = "dns_suffix\nns1\nns2 (raw s_addr, host order)\nroutes(dest/mask/gw per line)". */
int shim_parse_xml_config(const char *buffer, unsigned char *out, size_t out_len)
{
	static struct tunnel t;
	char tmp[9000];
	int ret;

	memset(&t, 0, sizeof(t));
	reset_fakes(NULL, 0, 0, 0);
	ret = parse_xml_config(&t, buffer);
	snprintf(tmp, sizeof(tmp), "%s\n%u\n%u\n%s",
	         t.ipv4.dns_suffix ? t.ipv4.dns_suffix : "(null)",
	         (unsigned) t.ipv4.ns1_addr.s_addr, (unsigned) t.ipv4.ns2_addr.s_addr, sh_routes);
	copy_out(tmp, out, out_len);
	free(t.ipv4.dns_suffix);
	return ret;
}
