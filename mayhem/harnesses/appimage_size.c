// AFL file-input harness for firejail --appimage's ELF size parser, appimage2_size()
// (src/firejail/appimage_size.c): it reads the ELF32/ELF64 header of the AppImage to find
// where the embedded filesystem starts. The input file is the AppImage.
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

long unsigned int appimage2_size(int fd);

int main(int argc, char **argv) {
	if (argc < 2)
		return 2;
	int fd = open(argv[1], O_RDONLY);
	if (fd < 0)
		return 2;
	printf("%lu\n", appimage2_size(fd));
	close(fd);
	return 0;
}
