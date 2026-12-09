/* Test-only shim (ADR-014): exposes userinput.c's static pure helpers. Not in Makefile.am. */
/* Rename the original exports so they do not clash with userinput.o in the same link. */
#define read_password shim_orig_read_password
#define read_from_stdin shim_orig_read_from_stdin
#include "userinput.c"
#undef read_password
#undef read_from_stdin

/* Returns the escaped length, or -1 when uri_escape returns NULL (empty input).
 * Output is truncated to out_len bytes. */
int shim_uri_escape(const char *s, unsigned char *out, size_t out_len)
{
	char *e = uri_escape(s);
	size_t n;

	if (e == NULL)
		return -1;
	n = strlen(e);
	if (n > out_len)
		n = out_len;
	memcpy(out, e, n);
	n = strlen(e);
	free(e);
	return (int) n;
}

/* Returns the unescaped length (up to the first NUL). */
int shim_uri_unescape(const char *s, unsigned char *out, size_t out_len)
{
	char *u = uri_unescape(s);
	size_t n;

	if (u == NULL)
		return -1;
	n = strlen(u);
	if (n > out_len)
		n = out_len;
	memcpy(out, u, n);
	n = strlen(u);
	free(u);
	return (int) n;
}

/* Feeds line + "\n" through a pipe to pinentry_read. Returns its code; *str_len is
 * the payload length, or -1 when it returned no string. Line is limited to 4000 bytes. */
int shim_pinentry_parse(const unsigned char *line, size_t line_len,
                        unsigned char *out, size_t out_len, int *str_len)
{
	int fds[2];
	char *ret = NULL;
	int code;
	unsigned char tmp[4100];

	*str_len = -1;
	if (line_len > 4000 || pipe(fds) == -1)
		return -1000;
	memcpy(tmp, line, line_len);
	tmp[line_len] = '\n';
	if (write(fds[1], tmp, line_len + 1) != (ssize_t)(line_len + 1)) {
		close(fds[0]); close(fds[1]);
		return -1000;
	}
	code = pinentry_read(fds[0], &ret);
	close(fds[0]); close(fds[1]);
	if (ret) {
		size_t n = strlen(ret);
		*str_len = (int) n;
		if (n > out_len)
			n = out_len;
		memcpy(out, ret, n);
		free(ret);
	}
	return code;
}
