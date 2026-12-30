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

# First bytes a visitor sends to a serial port (hex, in conn.log): they tell a generic probe
# from someone who speaks the device's protocol. The ports come from mh_capture.sh.
module MH;

export {
	const serial_ports: set[port] = { } &redef;
	const payload_bytes: count = 128 &redef;
}

redef record connection += {
	mh_payload: string &optional;
	mh_next_seq: count &default=0;
};

redef record Conn::Info += {
	mh_payload: string &optional &log;
};

event tcp_packet(c: connection, is_orig: bool, flags: string, seq: count, ack: count, len: count, payload: string)
	{
	if ( ! is_orig || len == 0 || c$id$resp_p !in serial_ports || seq < c$mh_next_seq )
		return;
	c$mh_next_seq = seq + len;
	if ( ! c?$mh_payload )
		c$mh_payload = "";
	if ( |c$mh_payload| < payload_bytes )
		c$mh_payload = sub_bytes(c$mh_payload + payload, 1, payload_bytes);
	}

event connection_state_remove(c: connection)
	{
	if ( c?$mh_payload && c?$conn )
		c$conn$mh_payload = bytestring_to_hexstr(c$mh_payload);
	}
