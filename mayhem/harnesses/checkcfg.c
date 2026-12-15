// AFL file-input harness for firejail.config parsing: checkcfg() in src/firejail/checkcfg.c,
// which firejail runs at startup on SYSCONFDIR/firejail.config. For the harness checkcfg.c is
// compiled a second time with SYSCONFDIR="." (build.sh), so it reads ./firejail.config: the
// harness copies the input there inside a fresh per-process directory under $TMPDIR.
#define _GNU_SOURCE
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int checkcfg(int val);

static char dir[PATH_MAX], cfgfile[PATH_MAX];

static void cleanup(void) {
	unlink(cfgfile);
	rmdir(dir);
}

int main(int argc, char **argv) {
	if (argc < 2)
		return 2;
	FILE *in = fopen(argv[1], "rb");
	if (!in)
		return 2;
	const char *td = getenv("TMPDIR");
	if (!td || !*td)
		td = "/tmp";
	snprintf(dir, sizeof(dir), "%s/fjcfg-XXXXXX", td);
	if (!mkdtemp(dir))
		return 2;
	snprintf(cfgfile, sizeof(cfgfile), "%s/firejail.config", dir);
	atexit(cleanup);
	FILE *out = fopen(cfgfile, "wb");
	if (!out)
		return 2;
	char buf[4096];
	size_t n;
	while ((n = fread(buf, 1, sizeof(buf), in)) > 0)
		fwrite(buf, 1, n, out);
	fclose(in);
	fclose(out);
	if (chdir(dir))
		return 2;
	// checkcfg(0) is the first call firejail's main() makes; it parses the whole file.
	checkcfg(0);
	return 0;
}
