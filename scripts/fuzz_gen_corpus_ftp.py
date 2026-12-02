#!/usr/bin/env python3
"""Write seed inputs for fuzz_applayerparserparse_ftp.

    fuzz_gen_corpus_ftp.py <outdir>

Run with FUZZ_APPLAYER=_ftp (or as fuzz_applayerparserparse_ftp), a
fuzzer started from an empty corpus mostly feeds the FTP parser random
one-way data and seldom reaches the code that pairs replies with
commands: multi-line and preliminary replies, PASV/EPSV/PORT/EPRT
parsing, transfers. These seeds are short, valid FTP sessions in the
fuzz target's input format, one per behaviour, for the fuzzer to mutate.

Measured (2026-12-03, coverage at load, no mutation): the 15 seeds reach
318 coverage points, a 20-minute run from an empty corpus 292, and the
OSS-Fuzz public corpus (3275 inputs) 398. Merged into the public corpus,
the seeds add 5 features and no new edges: they help local fuzzing that
starts from nothing, not OSS-Fuzz.

Input format (see src/tests/fuzz/fuzz_applayerparserparse.c): a 6-byte header (alproto,
IP protocol, source port, destination port) followed by chunks separated
by 01 D5 CA 7A, alternating client to server and server to client,
starting with the client.
"""
import os
import struct
import sys

SEP = b"\x01\xd5\xca\x7a"
ALPROTO_FTP = 3  # ignored when FUZZ_APPLAYER forces the protocol


def seed(chunks):
    """chunks: list of (direction, bytes), direction 'c' or 's'.

    Parts alternate client, server, client, ...: a chunk that would land in
    the wrong direction gets an empty part before it. Empty parts are not
    parsed but still switch direction, so each chunk keeps its own parser
    call (this is how a session that starts with the server banner, or two
    client segments in a row, is expressed)."""
    parts = []
    for d, data in chunks:
        want = 0 if d == "c" else 1
        if len(parts) % 2 != want:
            parts.append(b"")
        parts.append(data)
    return struct.pack("!BBHH", ALPROTO_FTP, 6, 40000, 21) + SEP.join(parts)


def c(line):
    return ("c", line.encode() + b"\r\n")


def s(line):
    return ("s", line.encode() + b"\r\n")


LOGIN = [s("220 ftp.example.org FTP server ready"), c("USER anonymous"),
         s("331 Please specify the password."), c("PASS guest@example.org"),
         s("230 Login successful.")]

SEEDS = {
    "login": LOGIN + [c("SYST"), s("215 UNIX Type: L8"), c("QUIT"), s("221 Goodbye.")],
    "multiline-banner": [("s", b"220-Welcome\r\n220-Authorised use only\r\n220 Ready\r\n"),
                         c("USER bob"), s("331 Password required"), c("PASS x"),
                         ("s", b"230-Last login: yesterday\r\n230 OK\r\n")],
    "feat": LOGIN + [c("FEAT"),
                     ("s", b"211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n"
                      b" SIZE\r\n TVFS\r\n UTF8\r\n211 End\r\n")],
    "pasv-retr": LOGIN + [c("TYPE I"), s("200 Switching to Binary mode."), c("PASV"),
                          s("227 Entering Passive Mode (192,168,1,10,195,149)."),
                          c("RETR /pub/file.tar.gz"),
                          s("150 Opening BINARY mode data connection for file.tar.gz (1048576 bytes)."),
                          s("226 Transfer complete.")],
    "epsv-stor": LOGIN + [c("EPSV"), s("229 Entering Extended Passive Mode (|||50001|)"),
                          c("STOR upload.bin"), s("150 Ok to send data."), s("226 Transfer complete.")],
    "port-list": LOGIN + [c("PORT 192,168,1,20,195,80"), s("200 PORT command successful."),
                          c("LIST -la"), s("150 Here comes the directory listing."),
                          s("226 Directory send OK.")],
    "eprt-v4-v6": LOGIN + [c("EPRT |1|192.168.1.20|50000|"), s("200 EPRT command successful."),
                           c("NLST"), s("150 Listing"), s("226 Done"),
                           c("EPRT |2|2001:db8::20|50002|"), s("200 EPRT command successful."),
                           c("RETR a"), s("425 Can't open data connection.")],
    "rest-resume": LOGIN + [c("SIZE big.iso"), s("213 4294967296"), c("REST 2147483648"),
                            s("350 Restart position accepted (2147483648)."), c("PASV"),
                            s("227 Entering Passive Mode (10,0,0,1,4,1)"), c("RETR big.iso"),
                            s("150 Opening data connection."), s("226 Transfer complete.")],
    "many-preliminary": LOGIN + [c("PASV"), s("227 Entering Passive Mode (10,0,0,1,4,2)"),
                                 c("RETR x")] + [s("150 still working %d" % i) for i in range(40)]
                                + [s("226 Done")],
    "pipelined": LOGIN + [("c", b"CWD /pub\r\nPWD\r\nTYPE A\r\nMODE S\r\nSTRU F\r\nNOOP\r\n"),
                          ("s", b"250 Directory changed.\r\n257 \"/pub\" is the current directory\r\n"
                           b"200 Type set to A.\r\n200 Mode set to S.\r\n200 Structure set to F.\r\n"
                           b"200 NOOP ok.\r\n")],
    "split-lines": [("s", b"220 rea"), ("s", b"dy\r\n"), ("c", b"US"), ("c", b"ER al"),
                    ("c", b"ice\r\n"), ("s", b"331 pass"), ("s", b"word\r\n"),
                    ("c", b"PASS secret\r"), ("c", b"\n"), ("s", b"230 ok\r\n")],
    "errors": LOGIN + [c("RETR /etc/shadow"), s("550 Permission denied."), c("XYZZY"),
                       s("500 Unknown command."), c("MKD new"), s("257 \"/new\" created"),
                       c("RNFR new"), s("350 Ready for RNTO."), c("RNTO old"), s("250 Rename successful."),
                       c("DELE old"), s("550 Delete operation failed."), c("RMD /"),
                       s("550 Remove directory operation failed.")],
    "auth-tls": [s("220 ready"), c("AUTH TLS"), s("234 Proceed with negotiation."),
                 ("c", b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00")],
    "long-line": LOGIN + [c("CWD " + "A" * 5000), s("550 Failed to change directory.")],
    "lf-only": [("s", b"220 ready\n"), ("c", b"USER u\n"), ("s", b"331 p\n"), ("c", b"PASS p\n"),
                ("s", b"230 ok\n"), ("c", b"PASV\n"), ("s", b"227 Entering Passive Mode (1,2,3,4,0,21)\n")],
}


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for name, chunks in SEEDS.items():
        with open(os.path.join(out, "ftp-" + name), "wb") as f:
            f.write(seed(chunks))
    print("wrote %d seeds to %s" % (len(SEEDS), out))


if __name__ == "__main__":
    main()
