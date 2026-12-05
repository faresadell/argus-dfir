"""C source of the SYNTHETIC, harmless executable used as ground truth for the capa / FLOSS adapters. It is compiled with gcc at test time and is
NEVER run by ARGUS or by the tests. Ground truth by construction:
  * capa: the code creates a TCP socket, converts an IP address from a string, connects and sends data (it is guarded by argc > 99, so even if
    someone ran it, it would not connect);
  * FLOSS static strings: the URL and the IPv4 address are plain literals;
  * FLOSS emulation: MARKER is stored only XOR-encoded (key 0x42) and decoded into a stack buffer at run time, so it is NOT a plain string in the file."""
ADDRESS = "198.51.100.23"                      # RFC 5737 documentation range
URL = f"http://{ADDRESS}:8080/argus-fixture/gate"
MARKER = "argus-decoded-marker"
KEY = 0x42


def c_source() -> str:
    enc = ", ".join(f"0x{ord(c) ^ KEY:02x}" for c in MARKER)
    return f"""#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
static const char URL[] = "{URL}";
__attribute__((noinline)) void use(const char *s) {{ puts(s); }}
int main(int argc, char **argv) {{
  (void)argv;
  int s = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in a; memset(&a, 0, sizeof a);
  a.sin_family = AF_INET; a.sin_port = htons(8080); inet_pton(AF_INET, "{ADDRESS}", &a.sin_addr);
  if (argc > 99 && connect(s, (struct sockaddr *)&a, sizeof a) == 0) send(s, URL, strlen(URL), 0);
  close(s);
  char x[{len(MARKER) + 4}]; const unsigned char k[] = {{{enc}}};
  for (int i = 0; i < {len(MARKER)}; i++) x[i] = (char)(k[i] ^ 0x{KEY:02x});
  x[{len(MARKER)}] = 0; use(x); return 0;
}}
"""


def build(out_path: str) -> bytes:
    import pathlib
    import subprocess
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        c = pathlib.Path(d) / "fixture.c"
        c.write_text(c_source())
        subprocess.run(["gcc", "-O0", "-o", out_path, str(c)], check=True)
    return pathlib.Path(out_path).read_bytes()
