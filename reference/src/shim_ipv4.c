/* Test-only shim (ADR-014): exposes the pure logic of ipv4.c. Not in Makefile.am.
 *
 * ipv4.c is included twice: once as compiled on macOS (netstat parser) and once with
 * HAVE_PROC_NET_ROUTE=1 (/proc/net/route parser). popen/open/fopen/freopen are redirected to
 * in-memory/tmp-file fakes so the original parsing and resolv.conf code runs on supplied text.
 * Every exported function of ipv4.c is renamed to shim_orig_<name> so the link has no clash. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <signal.h>
#include <setjmp.h>

static const char *shim_table = "";
static const unsigned char *shim_resolv_in = NULL;
static size_t shim_resolv_in_len = 0;
static char shim_resolv_path[512];

static FILE *shim_tmp_with(const char *data, size_t len)
{
	FILE *f = tmpfile();

	if (f == NULL)
		return NULL;
	if (len > 0)
		fwrite(data, 1, len, f);
	rewind(f);
	return f;
}
static FILE *shim_popen(const char *cmd, const char *mode)
{
	(void) cmd; (void) mode;
	return shim_tmp_with(shim_table, strlen(shim_table));
}
static int shim_pclose(FILE *f) { fclose(f); return 0; }
static int shim_open(const char *path, int flags)
{
	FILE *f = shim_tmp_with(shim_table, strlen(shim_table));
	int fd;

	(void) path; (void) flags;
	if (f == NULL)
		return -1;
	fd = dup(fileno(f));
	fclose(f);
	return fd;
}
static FILE *shim_fopen(const char *path, const char *mode)
{
	(void) path;
	return fopen(shim_resolv_path, mode);
}
static FILE *shim_freopen(const char *path, const char *mode, FILE *f)
{
	(void) path;
	return freopen(shim_resolv_path, mode, f);
}

#define popen shim_popen
#define pclose shim_pclose
#define open shim_open
#define fopen shim_fopen
#define freopen shim_freopen

/* ---- pass 1: as compiled on this Mac (HAVE_PROC_NET_ROUTE=0, netstat parser) ---- */
#define ipv4_drop_wrong_route shim_orig_ipv4_drop_wrong_route
#define ipv4_protect_tunnel_route shim_orig_ipv4_protect_tunnel_route
#define ipv4_add_split_vpn_route shim_orig_ipv4_add_split_vpn_route
#define ipv4_set_tunnel_routes shim_orig_ipv4_set_tunnel_routes
#define ipv4_restore_routes shim_orig_ipv4_restore_routes
#define ipv4_add_nameservers_to_resolv_conf shim_orig_ipv4_add_nameservers_to_resolv_conf
#define ipv4_del_nameservers_from_resolv_conf shim_orig_ipv4_del_nameservers_from_resolv_conf
#include "ipv4.c"
#undef ipv4_drop_wrong_route
#undef ipv4_protect_tunnel_route
#undef ipv4_add_split_vpn_route
#undef ipv4_set_tunnel_routes
#undef ipv4_restore_routes
#undef ipv4_add_nameservers_to_resolv_conf
#undef ipv4_del_nameservers_from_resolv_conf

/* ---- pass 2: /proc/net/route parser; every name gets a p2_ prefix ---- */
#undef HAVE_PROC_NET_ROUTE
#define HAVE_PROC_NET_ROUTE 1
#define show_route_buffer p2_show_route_buffer
#define err_ipv4_str p2_err_ipv4_str
#define ipv4_show_route p2_ipv4_show_route
#define route_init p2_route_init
#define route_destroy p2_route_destroy
#define ipv4_get_route p2_ipv4_get_route
#define ipv4_set_route p2_ipv4_set_route
#define ipv4_del_route p2_ipv4_del_route
#define add_text_route p2_add_text_route
#define ipv4_set_split_routes p2_ipv4_set_split_routes
#define ipv4_set_default_routes p2_ipv4_set_default_routes
#define replace_char p2_replace_char
#define ipv4_drop_wrong_route p2_ipv4_drop_wrong_route
#define ipv4_protect_tunnel_route p2_ipv4_protect_tunnel_route
#define ipv4_add_split_vpn_route p2_ipv4_add_split_vpn_route
#define ipv4_set_tunnel_routes p2_ipv4_set_tunnel_routes
#define ipv4_restore_routes p2_ipv4_restore_routes
#define ipv4_add_nameservers_to_resolv_conf p2_ipv4_add_nameservers_to_resolv_conf
#define ipv4_del_nameservers_from_resolv_conf p2_ipv4_del_nameservers_from_resolv_conf
#include "ipv4.c"
#undef show_route_buffer
#undef err_ipv4_str
#undef ipv4_show_route
#undef route_init
#undef route_destroy
#undef ipv4_get_route
#undef ipv4_set_route
#undef ipv4_del_route
#undef add_text_route
#undef ipv4_set_split_routes
#undef ipv4_set_default_routes
#undef replace_char
#undef ipv4_drop_wrong_route
#undef ipv4_protect_tunnel_route
#undef ipv4_add_split_vpn_route
#undef ipv4_set_tunnel_routes
#undef ipv4_restore_routes
#undef ipv4_add_nameservers_to_resolv_conf
#undef ipv4_del_nameservers_from_resolv_conf

#undef popen
#undef pclose
#undef open
#undef fopen
#undef freopen

static int shim_copy_str(const char *s, unsigned char *out, size_t out_len)
{
	size_t n;

	if (s == NULL)
		return -1;
	n = strlen(s);
	memcpy(out, s, n < out_len ? n : out_len);
	return (int) n;
}

/* Text of ipv4.c's err_ipv4_str. code -1 (strerror(errno)) is not covered: returns -1. */
int shim_err_ipv4_str(int code, unsigned char *out, size_t out_len)
{
	if (code == ERR_IPV4_SEE_ERRNO)
		return -1;
	return shim_copy_str(err_ipv4_str(code), out, out_len);
}

/* ipv4_show_route for a route built from scalars; iface may be NULL. dest/mask/gtw are
 * s_addr values (network byte order as stored). Returns the string length. */
int shim_show_route(unsigned int dest, unsigned int mask, unsigned int gtw,
                    int has_gateway, const char *iface,
                    unsigned char *out, size_t out_len)
{
	struct rtentry r;
	int n;

	route_init(&r);
	route_dest(&r).s_addr = dest;
	route_mask(&r).s_addr = mask;
	route_gtw(&r).s_addr = gtw;
	if (has_gateway)
		r.rt_flags |= RTF_GATEWAY;
	route_iface(&r) = iface ? strdup(iface) : NULL;
	n = shim_copy_str(ipv4_show_route(&r), out, out_len);
	route_destroy(&r);
	return n;
}

/* The original dereferences NULL on malformed tables (strtok_r/strtoul/strcmp on NULL). A crash
 * recording would let any port result pass, so the shim turns the fault into the code -1000. */
#define SHIM_CRASH -1000
static sigjmp_buf shim_jb;
static void shim_on_fault(int sig) { (void) sig; siglongjmp(shim_jb, 1); }

#define SHIM_GET_ROUTE_BODY(GET)                                                     \
	struct rtentry r;                                                            \
	int ret;                                                                     \
	shim_table = table;                                                          \
	route_init(&r);                                                              \
	route_dest(&r).s_addr = dest;                                                \
	route_mask(&r).s_addr = mask;                                                \
	route_gtw(&r).s_addr = gtw;                                                  \
	r.rt_metric = (short) metric;                                                \
	route_iface(&r) = iface ? strdup(iface) : NULL;                              \
	{                                                                            \
		struct sigaction sa, old_segv, old_bus;                              \
		memset(&sa, 0, sizeof(sa));                                          \
		sa.sa_handler = shim_on_fault;                                       \
		sa.sa_flags = SA_NODEFER;                                            \
		sigaction(SIGSEGV, &sa, &old_segv);                                  \
		sigaction(SIGBUS, &sa, &old_bus);                                    \
		if (sigsetjmp(shim_jb, 1) == 0) {                                    \
			ret = GET(&r);                                               \
			sigaction(SIGSEGV, &old_segv, NULL);                         \
			sigaction(SIGBUS, &old_bus, NULL);                           \
		} else {                                                             \
			sigaction(SIGSEGV, &old_segv, NULL);                         \
			sigaction(SIGBUS, &old_bus, NULL);                           \
			*odest = *omask = *ogtw = 0; *oflags = 0; *ometric = 0;      \
			*omtu = *owindow = 0; *oirtt = 0; *iface_len = -1;           \
			return SHIM_CRASH;                                           \
		}                                                                    \
	}                                                                            \
	*odest = route_dest(&r).s_addr;                                              \
	*omask = route_mask(&r).s_addr;                                              \
	*ogtw = route_gtw(&r).s_addr;                                                \
	*oflags = (unsigned short) r.rt_flags;                                       \
	*ometric = r.rt_metric;                                                      \
	*omtu = (unsigned int) r.rt_mtu;                                             \
	*owindow = (unsigned int) r.rt_window;                                       \
	*oirtt = r.rt_irtt;                                                          \
	*iface_len = -1;                                                             \
	if (route_iface(&r)) {                                                       \
		*iface_len = (int) strlen(route_iface(&r));                          \
		memcpy(out, route_iface(&r),                                         \
		       (size_t) *iface_len < out_len ? (size_t) *iface_len : out_len); \
	}                                                                            \
	route_destroy(&r);                                                           \
	return ret;

/* ipv4_get_route over macOS `netstat -f inet -rn` text. iface may be NULL ("!x" = not x). */
int shim_get_route_netstat(const char *table, unsigned int dest, unsigned int mask,
                           unsigned int gtw, int metric, const char *iface,
                           unsigned int *odest, unsigned int *omask, unsigned int *ogtw,
                           int *oflags, int *ometric, unsigned int *omtu,
                           unsigned int *owindow, int *oirtt,
                           unsigned char *out, size_t out_len, int *iface_len)
{
	SHIM_GET_ROUTE_BODY(ipv4_get_route)
}

/* Same over /proc/net/route text (tab-separated, as the Linux kernel writes it). */
int shim_get_route_proc(const char *table, unsigned int dest, unsigned int mask,
                        unsigned int gtw, int metric, const char *iface,
                        unsigned int *odest, unsigned int *omask, unsigned int *ogtw,
                        int *oflags, int *ometric, unsigned int *omtu,
                        unsigned int *owindow, int *oirtt,
                        unsigned char *out, size_t out_len, int *iface_len)
{
	SHIM_GET_ROUTE_BODY(p2_ipv4_get_route)
}

/* add_text_route: appends ",dest/mask/gw" to ipparam when it starts with "openfortivpn".
 * ipparam/dest/mask/gw may be NULL. Returns the new ipparam length, -1 if NULL. */
int shim_add_text_route(const char *ipparam, const char *dest, const char *mask,
                        const char *gw, unsigned char *out, size_t out_len)
{
	struct tunnel t;
	struct vpn_config cfg;
	int n;

	memset(&t, 0, sizeof(t));
	memset(&cfg, 0, sizeof(cfg));
	t.config = &cfg;
	cfg.pppd_ipparam = ipparam ? strdup(ipparam) : NULL;
	add_text_route(&t, dest, mask, gw);
	n = shim_copy_str(cfg.pppd_ipparam, out, out_len);
	free(cfg.pppd_ipparam);
	return n;
}

/* ipv4_add_split_vpn_route with `count` routes already registered. gateway may be NULL.
 * Outputs the new route entry and the new count. Side effect (setenv) is not observable. */
int shim_add_split_route(int count, const char *dest, const char *mask, const char *gateway,
                         const char *ppp_iface,
                         unsigned int *odest, unsigned int *omask, unsigned int *ogtw,
                         int *oflags, int *new_count,
                         unsigned char *out, size_t out_len, int *iface_len)
{
	struct tunnel t;
	struct vpn_config cfg;
	struct rtentry *r;
	char *d, *m, *g, *pi;
	int ret;

	/* the real caller passes non-NULL strings and a count in 0..MAX; C faults/aborts otherwise */
	if (count < 0 || count > MAX_SPLIT_ROUTES || !dest || !mask || !ppp_iface)
		return SHIM_CRASH;
	d = strdup(dest); m = strdup(mask); g = gateway ? strdup(gateway) : NULL;
	pi = strdup(ppp_iface);
	memset(&t, 0, sizeof(t));
	memset(&cfg, 0, sizeof(cfg));
	t.config = &cfg;
	t.ipv4.split_routes = count;
	strncpy(t.ppp_iface, pi, sizeof(t.ppp_iface) - 1);
	ret = shim_orig_ipv4_add_split_vpn_route(&t, d, m, g);
	*new_count = t.ipv4.split_routes;
	*odest = *omask = *ogtw = 0;
	*oflags = 0;
	*iface_len = -1;
	if (ret == 0) {
		r = &t.ipv4.split_rt[t.ipv4.split_routes - 1];
		*odest = route_dest(r).s_addr;
		*omask = route_mask(r).s_addr;
		*ogtw = route_gtw(r).s_addr;
		*oflags = (unsigned short) r->rt_flags;
		if (route_iface(r)) {
			*iface_len = (int) strlen(route_iface(r));
			memcpy(out, route_iface(r),
			       (size_t) *iface_len < out_len ? (size_t) *iface_len : out_len);
			free(route_iface(r));
		}
	}
	free(t.ipv4.split_rt);
	free(d); free(m); free(g); free(pi);
	return ret;
}

static void shim_resolv_setup(const unsigned char *content, size_t len)
{
	const char *tmp = getenv("TMPDIR");
	int fd;

	snprintf(shim_resolv_path, sizeof(shim_resolv_path), "%s/shim_ipv4_resolv.%d",
	         tmp ? tmp : "/tmp", (int) getpid());
	fd = open(shim_resolv_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd >= 0) {
		if (len > 0 && write(fd, content, len) < 0)
			len = 0;
		close(fd);
	}
}

static void shim_resolv_collect(unsigned char *out, size_t out_len, int *out_n)
{
	int fd = open(shim_resolv_path, O_RDONLY);
	size_t total = 0;
	ssize_t r;
	unsigned char chunk[4096];

	*out_n = -1;
	if (fd >= 0) {
		while ((r = read(fd, chunk, sizeof(chunk))) > 0) {
			if (total < out_len)
				memcpy(out + total, chunk,
				       (size_t) r < out_len - total ? (size_t) r : out_len - total);
			total += (size_t) r;
		}
		if (r == 0)
			*out_n = (int) total;
		close(fd);
	}
	unlink(shim_resolv_path);
}

/* ipv4_add_nameservers_to_resolv_conf on `content` (the file). ns1/ns2 are s_addr values,
 * dns_suffix may be NULL. Outputs the file after the call and the three *_was_there flags. */
int shim_resolv_add(const unsigned char *content, size_t content_len, unsigned int ns1,
                    unsigned int ns2, const char *dns_suffix,
                    int *ns1_was, int *ns2_was, int *suffix_was,
                    unsigned char *out, size_t out_len, int *out_n)
{
	struct tunnel t;
	struct vpn_config cfg;
	char *suffix = dns_suffix ? strdup(dns_suffix) : NULL;
	int ret;

	memset(&t, 0, sizeof(t));
	memset(&cfg, 0, sizeof(cfg));
	t.config = &cfg;
	t.ipv4.ns1_addr.s_addr = ns1;
	t.ipv4.ns2_addr.s_addr = ns2;
	t.ipv4.dns_suffix = suffix;
	shim_resolv_setup(content, content_len);
	ret = shim_orig_ipv4_add_nameservers_to_resolv_conf(&t);
	*ns1_was = t.ipv4.ns1_was_there;
	*ns2_was = t.ipv4.ns2_was_there;
	*suffix_was = t.ipv4.dns_suffix_was_there;
	shim_resolv_collect(out, out_len, out_n);
	free(suffix);
	return ret;
}

/* ipv4_del_nameservers_from_resolv_conf; the *_was flags are inputs here. */
int shim_resolv_del(const unsigned char *content, size_t content_len, unsigned int ns1,
                    unsigned int ns2, const char *dns_suffix,
                    int ns1_was, int ns2_was, int suffix_was,
                    unsigned char *out, size_t out_len, int *out_n)
{
	struct tunnel t;
	struct vpn_config cfg;
	char *suffix = dns_suffix ? strdup(dns_suffix) : NULL;
	int ret;

	memset(&t, 0, sizeof(t));
	memset(&cfg, 0, sizeof(cfg));
	t.config = &cfg;
	t.ipv4.ns1_addr.s_addr = ns1;
	t.ipv4.ns2_addr.s_addr = ns2;
	t.ipv4.dns_suffix = suffix;
	t.ipv4.ns1_was_there = ns1_was;
	t.ipv4.ns2_was_there = ns2_was;
	t.ipv4.dns_suffix_was_there = suffix_was;
	shim_resolv_setup(content, content_len);
	ret = shim_orig_ipv4_del_nameservers_from_resolv_conf(&t);
	shim_resolv_collect(out, out_len, out_n);
	free(suffix);
	return ret;
}
