// AFL file-input harness for fnettrace-sni / fnettrace-dns packet parsing. The tool reads
// Ethernet frames from a root-only PF_PACKET socket; here the input file is one frame. The
// tool's main.c is #included (its main renamed) so the static print_tls()/print_dns() are
// reachable, and the per-packet body of run_trace() is replayed verbatim on the input,
// in the same MAX_BUF_SIZE stack buffer.
#define main fnettrace_tool_main
#if defined(PACKET_SNI)
#include "../../src/fnettrace-sni/main.c"
#elif defined(PACKET_DNS)
#include "../../src/fnettrace-dns/main.c"
#else
#error "define PACKET_SNI or PACKET_DNS"
#endif
#undef main

int main(int argc, char **argv) {
	if (argc < 2)
		return 2;
	FILE *fp = fopen(argv[1], "rb");
	if (!fp)
		return 2;
	unsigned char buf[MAX_BUF_SIZE];
	memset(buf, 0, sizeof(buf));
	unsigned bytes = (unsigned) fread(buf, 1, MAX_BUF_SIZE, fp);
	fclose(fp);

#if defined(PACKET_SNI)
	if (bytes >= (14 + 20 + 20)) { // size of  MAC + IP + TCP headers
		uint8_t ip_hlen = (buf[14] & 0x0f) * 4;
		uint16_t port_dest;
		memcpy(&port_dest, buf + 14 + ip_hlen + 2, 2);
		port_dest = ntohs(port_dest);
		uint32_t ip_dest;
		memcpy(&ip_dest, buf + 14 + 16, 4);
		ip_dest = ntohl(ip_dest);
		uint8_t tcp_hlen = (buf[14 + ip_hlen + 12] & 0xf0) >> 2;
		print_tls(ip_dest, buf + 14 + ip_hlen + tcp_hlen, bytes - 14 - ip_hlen - tcp_hlen);
	}
#else
	if (bytes >= (14 + 20 + 8)) { // size of  MAC + IP + UDP headers
		uint8_t ip_hlen = (buf[14] & 0x0f) * 4;
		uint16_t port_src;
		memcpy(&port_src, buf + 14 + ip_hlen, 2);
		port_src = ntohs(port_src);
		uint8_t protocol = buf[14 + 9];
		uint32_t ip_src;
		memcpy(&ip_src, buf + 14 + 12, 4);
		ip_src = ntohl(ip_src);
		if (port_src == 53 && protocol == 0x11) // UDP protocol
			print_dns(ip_src, buf + 14 + ip_hlen + 8);
	}
#endif
	return 0;
}
