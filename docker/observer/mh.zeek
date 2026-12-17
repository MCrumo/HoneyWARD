# Zeek settings of the medical honeypot observer (loaded after site/local.zeek).
@load policy/tuning/json-logs

# Credentials of HTTP Basic logins (web of the Digi, Orthanc REST) in http.log.
redef HTTP::default_capture_password = T;
# Mirrored bridge traffic may carry offloaded (wrong) checksums and GRO-merged packets
# larger than Zeek's default snap length.
redef ignore_checksums = T;
redef Pcap::snaplen = 65535;
# One file per log per hour; the capture script compresses and expires old ones.
redef Log::default_rotation_interval = 1 hr;
