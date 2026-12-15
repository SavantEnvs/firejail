// AFL file-input wrapper that drives a firejail helper's real main() with the input file
// placed where that tool's CLI expects untrusted data. The tool's main.c is compiled with
// -Dmain=tool_main; this file is compiled with one of the WRAP_* macros below.
// Scratch files go to a per-process name under $TMPDIR and are removed at exit.
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern int tool_main(int argc, char **argv);

static char out[PATH_MAX], post[PATH_MAX], copy[PATH_MAX];

static void cleanup(void) {
	unlink(out);
	unlink(post);
	unlink(copy);
}

static char *slurp(const char *path, size_t *len) {
	FILE *fp = fopen(path, "rb");
	if (!fp) {
		perror(path);
		exit(2);
	}
	size_t cap = 4096, n = 0;
	char *buf = malloc(cap + 1);
	size_t r;
	while (buf && (r = fread(buf + n, 1, cap - n, fp)) > 0) {
		n += r;
		if (n == cap) {
			cap *= 2;
			buf = realloc(buf, cap + 1);
		}
	}
	fclose(fp);
	if (!buf)
		exit(2);
	buf[n] = '\0';
	*len = n;
	return buf;
}

int main(int argc, char **argv) {
	if (argc < 2) {
		fprintf(stderr, "usage: %s INPUT\n", argv[0]);
		return 2;
	}
	const char *td = getenv("TMPDIR");
	if (!td || !*td)
		td = "/tmp";
	snprintf(out, sizeof(out), "%s/fjfuzz-%d.out", td, (int) getpid());
	snprintf(post, sizeof(post), "%s/fjfuzz-%d.post", td, (int) getpid());
	snprintf(copy, sizeof(copy), "%s/fjfuzz-%d.in", td, (int) getpid());
	atexit(cleanup);

#if defined(WRAP_FSECCOMP)
	// First byte picks the fseccomp sub-command, the rest is the syscall list string
	// (e.g. "@default,!chmod,mount:EPERM"), exactly as firejail passes it on argv.
	size_t len;
	char *buf = slurp(argv[1], &len);
	if (len == 0)
		return 0;
	char *list = buf + 1;
	unsigned mode = (unsigned char) buf[0] % 5;
	char *av[8];
	int ac = 0;
	av[ac++] = "fseccomp";
	switch (mode) {
	case 0: av[ac++] = "drop"; av[ac++] = out; av[ac++] = post; av[ac++] = list; break;
	case 1: av[ac++] = "keep"; av[ac++] = out; av[ac++] = post; av[ac++] = list; break;
	case 2: av[ac++] = "default"; av[ac++] = "drop"; av[ac++] = out; av[ac++] = post; av[ac++] = list; break;
	case 3: av[ac++] = "drop32"; av[ac++] = out; av[ac++] = post; av[ac++] = list; break;
	default: av[ac++] = "protocol"; av[ac++] = "build"; av[ac++] = list; av[ac++] = out; break;
	}
	av[ac] = NULL;
	return tool_main(ac, av);
#elif defined(WRAP_FSEC_OPTIMIZE)
	// fsec-optimize rewrites its argument in place: run it on a scratch copy of the input.
	size_t len;
	char *buf = slurp(argv[1], &len);
	FILE *fp = fopen(copy, "wb");
	if (!fp || fwrite(buf, 1, len, fp) != len)
		return 2;
	fclose(fp);
	char *av[] = {"fsec-optimize", copy, NULL};
	return tool_main(2, av);
#elif defined(WRAP_FNETTRACE_SQUASH)
	char arg[PATH_MAX + 16];
	snprintf(arg, sizeof(arg), "--squash-map=%s", argv[1]);
	char *av[] = {"fnettrace", arg, NULL};
	return tool_main(2, av);
#elif defined(WRAP_FNETFILTER)
	// The input is the netfilter template; $ARG1/$ARG2 get substituted from the comma list.
	char arg[PATH_MAX + 64];
	snprintf(arg, sizeof(arg), "%s,192.168.1.1,eth0", argv[1]);
	char *av[] = {"fnetfilter", arg, out, NULL};
	return tool_main(3, av);
#else
#error "define one WRAP_* macro"
#endif
}
