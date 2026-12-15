// AFL file-input harness for firejail's profile parser: profile_read() -> profile_check_line(),
// macro expansion, include handling, and the option parsers profile lines feed (caps, seccomp
// lists, protocols, dbus, landlock, private-*, env, ...).
//
// Why a harness and not `firejail --profile=FILE`: inside a container firejail detects an
// "existing sandbox" (src/firejail/no_sandbox.c) and execs the program without reading the
// profile. profile.c is #included so the harness can start at include_level 1: the top-level
// read (include_level 0) records the profile in /run/firejail/profile/<pid>, which needs root,
// while an included profile is parsed by the same code without that bookkeeping.
// Everything else links the real firejail objects (main.c compiled with -Dmain=fj_main).
#define _GNU_SOURCE
#include "../../src/firejail/profile.c"
#include <ftw.h>
#include <limits.h>
#include <pwd.h>

static char home[PATH_MAX];

static int rm_one(const char *p, const struct stat *sb, int flag, struct FTW *ftw) {
	(void) sb; (void) flag; (void) ftw;
	remove(p);
	return 0;
}

static void cleanup(void) {
	if (*home)
		nftw(home, rm_one, 16, FTW_DEPTH | FTW_PHYS);
}

int main(int argc, char **argv) {
	if (argc < 2)
		return 2;
	// What main()/init_cfg() set before any profile is read.
	firejail_uid = getuid();
	struct passwd *pw = getpwuid(getuid());
	cfg.username = strdup(pw ? pw->pw_name : "mayhem");
	cfg.usershell = strdup(pw && pw->pw_shell ? pw->pw_shell : "/bin/sh");
	// A per-process scratch home: profile macros (${HOME}, ${DOWNLOADS}, ...) expand under it.
	const char *td = getenv("TMPDIR");
	if (!td || !*td)
		td = "/tmp";
	snprintf(home, sizeof(home), "%s/fjhome-XXXXXX", td);
	if (!mkdtemp(home))
		return 2;
	atexit(cleanup);
	cfg.homedir = home;

	include_level = 1;
	profile_read(argv[1]);
	return 0;
}
