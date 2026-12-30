#!/bin/sh
# Compress a pcap file the ring has just closed (tcpdump -z runs this with the file name).
# -f: from the second turn of the ring on, the .gz of the previous turn already exists;
# plain gzip would keep that old file and leave the new one uncompressed.
exec gzip -f "$1"
