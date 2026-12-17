#!/usr/bin/env python3
"""Build an Open Integration Engine (Mirth) channel that collects HL7 v2 from a Digi port.

    oie_channel.py --name NAME --host HOST --port PORT [--id UUID] > channel.xml

The channel's source is a TCP Listener in client mode: it connects to the Digi's
raw TCP service for a serial port, reads MLLP-framed HL7 v2 messages from the
bedside monitor and answers each with an auto-generated ACK (MSA|AA), as an
integration engine in a hospital would. The destination is a Channel Writer to
nowhere: messages are kept in the engine's message store, which is what a
visitor who logs in to the administrator sees.

Built from templates/oie_channel_skeleton.xml (an exported example channel from
nextgenhealthcare/connect-examples, format 3.6.0, which the engine migrates on
import); the TCP and HL7 v2 property names and defaults are taken from the
engine's source (TcpReceiverProperties, MLLPModeProperties, HL7v2*Properties).
"""
import argparse
import os
import uuid
import xml.etree.ElementTree as ET

V = "3.6.0"


def el(tag, text=None, **attrs):
    e = ET.Element(tag, attrs)
    if text is not None:
        e.text = text
    return e


def children(parent, pairs):
    for tag, text in pairs:
        parent.append(el(tag, text))
    return parent


def hl7v2_props(tag):
    p = el(tag, **{"class": "com.mirth.connect.plugins.datatypes.hl7v2.HL7v2DataTypeProperties", "version": V})
    ser = el("serializationProperties",
             **{"class": "com.mirth.connect.plugins.datatypes.hl7v2.HL7v2SerializationProperties", "version": V})
    children(ser, [("handleRepetitions", "true"), ("handleSubcomponents", "true"), ("useStrictParser", "false"),
                   ("useStrictValidation", "false"), ("stripNamespaces", "false"),
                   ("segmentDelimiter", "\\r"), ("convertLineBreaks", "true")])
    des = el("deserializationProperties",
             **{"class": "com.mirth.connect.plugins.datatypes.hl7v2.HL7v2DeserializationProperties", "version": V})
    children(des, [("useStrictParser", "false"), ("useStrictValidation", "false"), ("segmentDelimiter", "\\r")])
    bat = el("batchProperties",
             **{"class": "com.mirth.connect.plugins.datatypes.hl7v2.HL7v2BatchProperties", "version": V})
    children(bat, [("splitType", "MSH_Segment"), ("batchScript", "")])
    gen = el("responseGenerationProperties",
             **{"class": "com.mirth.connect.plugins.datatypes.hl7v2.HL7v2ResponseGenerationProperties", "version": V})
    children(gen, [("segmentDelimiter", "\\r"), ("successfulACKCode", "AA"), ("successfulACKMessage", ""),
                   ("errorACKCode", "AE"), ("errorACKMessage", "An Error Occurred Processing Message."),
                   ("rejectedACKCode", "AR"), ("rejectedACKMessage", "Message Rejected."),
                   ("msh15ACKAccept", "false"), ("dateFormat", "yyyyMMddHHmmss.SSS")])
    val = el("responseValidationProperties",
             **{"class": "com.mirth.connect.plugins.datatypes.hl7v2.HL7v2ResponseValidationProperties", "version": V})
    children(val, [("successfulACKCode", "AA,CA"), ("errorACKCode", "AE,CE"), ("rejectedACKCode", "AR,CR"),
                   ("validateMessageControlId", "true"), ("originalMessageControlId", "Destination_Encoded"),
                   ("originalIdMapVariable", "")])
    for x in (ser, des, bat, gen, val):
        p.append(x)
    return p


def tcp_client_props(host, port):
    p = el("properties", **{"class": "com.mirth.connect.connectors.tcp.TcpReceiverProperties", "version": V})
    p.append(el("pluginProperties"))
    lcp = el("listenerConnectorProperties", version=V)
    children(lcp, [("host", "0.0.0.0"), ("port", "6661")])
    p.append(lcp)
    scp = el("sourceConnectorProperties", version=V)
    children(scp, [("responseVariable", "Auto-generate (After source transformer)"),
                   ("respondAfterProcessing", "true"), ("processBatch", "false"), ("firstResponse", "true"),
                   ("processingThreads", "1")])
    res = el("resourceIds", **{"class": "linked-hash-map"})
    entry = el("entry")
    children(entry, [("string", "Default Resource"), ("string", "[Default Resource]")])
    res.append(entry)
    scp.append(res)
    scp.append(el("queueBufferSize", "1000"))
    p.append(scp)
    mode = el("transmissionModeProperties", **{"class": "com.mirth.connect.plugins.mllpmode.MLLPModeProperties"})
    children(mode, [("pluginPointName", "MLLP"), ("startOfMessageBytes", "0B"), ("endOfMessageBytes", "1C0D"),
                    ("useMLLPv2", "false"), ("ackBytes", "06"), ("nackBytes", "15"), ("maxRetries", "2")])
    p.append(mode)
    children(p, [("serverMode", "false"), ("remoteAddress", host), ("remotePort", str(port)),
                 ("overrideLocalBinding", "false"), ("reconnectInterval", "5000"), ("receiveTimeout", "0"),
                 ("bufferSize", "65536"), ("maxConnections", "10"), ("keepConnectionOpen", "true"),
                 ("dataTypeBinary", "false"), ("charsetEncoding", "DEFAULT_ENCODING"),
                 ("respondOnNewConnection", "0"), ("responseAddress", ""), ("responsePort", "")])
    return p


def set_hl7v2(transformer):
    for tag in ("inboundDataType", "outboundDataType"):
        transformer.find(tag).text = "HL7V2"
    for tag in ("inboundProperties", "outboundProperties"):
        old = transformer.find(tag)
        idx = list(transformer).index(old)
        transformer.remove(old)
        transformer.insert(idx, hl7v2_props(tag))


def build(name, host, port, cid):
    here = os.path.dirname(os.path.abspath(__file__))
    root = ET.parse(os.path.join(here, "templates", "oie_channel_skeleton.xml")).getroot()
    root.find("id").text = cid
    root.find("name").text = name
    root.find("description").text = "HL7 v2 vital signs from the bedside monitor (serial over TCP, device server)."
    root.find("revision").text = "1"
    src = root.find("sourceConnector")
    src.find("name").text = "sourceConnector"
    old = src.find("properties")
    idx = list(src).index(old)
    src.remove(old)
    src.insert(idx, tcp_client_props(host, port))
    src.find("transportName").text = "TCP Listener"
    for t in root.iter("transformer"):
        set_hl7v2(t)
    for t in root.iter("responseTransformer"):
        set_hl7v2(t)
    for tr in root.iter("transformer"):
        tmpl = tr.find("inboundTemplate")
        if tmpl is not None:
            tmpl.text = None
    # the skeleton came with an XSD-validating source filter and example steps: drop them all
    for tag in ("filter", "transformer", "responseTransformer"):
        for node in root.iter(tag):
            els = node.find("elements")
            if els is not None:
                for child in list(els):
                    els.remove(child)
    ed = root.find("exportData")
    if ed is not None:
        root.remove(ed)
    return ET.tostring(root, encoding="unicode")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--name", required=True)
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--id", default=None, help="channel UUID (default: random)")
    a = ap.parse_args()
    print(build(a.name, a.host, a.port, a.id or str(uuid.uuid4())))


if __name__ == "__main__":
    main()
