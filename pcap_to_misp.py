import base64
import hashlib
import os

from pymisp import MISPEvent, MISPObject
from scapy.all import rdpcap, IP, TCP, UDP, DNS, DNSQR, DNSRR


def parse_pcap(pcap_path):
    """
    Read the PCAP and return two lists:
      - unique network connections
      - unique DNS answer records
    """

    # Drafted with Qwen3.6-35B-A3B-UD-Q6_K_XL.gguf using pi and llama.cpp
    # Then modified by myself
    print(f"Reading {pcap_path} ...")
    packets = rdpcap(pcap_path)
    print(f"Loaded {len(packets)} packets.")

    connections: dict[tuple, int]= {}
    dns_records = []

    for pkt in packets:
        # Only process packets with an IP layer
        if not pkt.haslayer(IP):
            continue

        ip_layer = pkt[IP]

        # TCP / UDP connections
        for proto in (TCP, UDP):
            if pkt.haslayer(proto):
                proto_layer = pkt[proto]
                flow_key = (
                    ip_layer.src, # ip-src
                    proto_layer.sport, # src-port
                    ip_layer.dst, # ip-dst
                    proto_layer.dport, # dst-port
                    "IP", # layer3-protocol
                    proto.__name__, # layer4-protocol
                )
                if flow_key not in connections:
                    connections[flow_key] = 1
                else:
                    connections[flow_key] += 1

        # DNS queries & answers
        if pkt.haslayer(DNS):
            dns_layer = pkt[DNS]

            # response packets (qr=1) for dns-response objects
            if dns_layer.qr == 1 and dns_layer.ancount > 0:
                for r in dns_layer.an:
                    rdata = r.rdata.decode() if isinstance(r.rdata, bytes) else str(r.rdata)
                    hostname = r.rrname.decode() if isinstance(r.rrname, bytes) else str(r.rrname)
                    rtype_num = int(r.type)
                    # Map DNS type numbers to names (common types only)
                    type_names = {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 2: "NS", 12: "PTR", 16: "TXT"}
                    rtype_name = type_names.get(rtype_num)
                    if rtype_name:
                        dns_key = (
                            hostname.rstrip("."), # queried-domain
                            rdata.rstrip(".") if rtype_name in ("CNAME", "MX", "NS", "PTR") else rdata, # dns_answer
                            rtype_name, # type
                        )
                        if dns_key not in dns_records:
                            dns_records.append(dns_key)

    print(f"Found {len(connections)} unique network flows.")
    print(f"Found {len(dns_records)} unique DNS records.")
    return connections, dns_records, len(packets)


def compute_file_hash(file_path, algorithm='sha256'):
    """Compute the hash of a file using the specified algorithm."""

    # https://www.geeksforgeeks.org/python/python-program-to-find-hash-of-file/
    hash_func = hashlib.new(algorithm)
    
    with open(file_path, 'rb') as file:
        # Read the file in chunks of 8192 bytes
        while chunk := file.read(8192):
            hash_func.update(chunk)
    
    return hash_func.hexdigest()


def create_misp_event(misp, connections, dns_records, pcap_file, packet_count, python_file):
    """Upload the network connections and DNS records to a new MISP event."""

    # Create a new MISP event
    event = MISPEvent()
    event.info = "Network Packet Capture"
    event.distribution = 1
    event.threat_level_id = 2
    event.analysis = 2

    # Add a note
    event.add_note(
        "Automatically generated event from PCAP analysis."
    )

    # Add an attribute to the event
    event.add_attribute(
        category="External analysis",
        type="text",
        value="Automatically generated event from PCAP analysis.",
        distribution=0,
    )
    event.add_attribute(
        category="External analysis",
        type="filename|sha256",
        value=f"{pcap_file}|{compute_file_hash(pcap_file)}",
        comment=f"This is the PCAP file used for analysis with {packet_count} packets.",
        to_ids=False,
    )

    # Every connection is added as a MISP object
    for conn in connections:
        src_ip, src_port, dst_ip, dst_port, layer3_proto, layer4_proto = conn
        obj = MISPObject(name="network-connection")
        obj.add_attribute(
            object_relation="ip-src",
            simple_value=src_ip,
        )
        obj.add_attribute(
            object_relation="src-port",
            simple_value=str(src_port),
        )
        obj.add_attribute(
            object_relation="ip-dst",
            simple_value=dst_ip,
        )
        obj.add_attribute(
            object_relation="dst-port",
            simple_value=str(dst_port),
        )
        obj.add_attribute(
            object_relation="layer3-protocol",
            simple_value=layer3_proto,
        )
        obj.add_attribute(
            object_relation="layer4-protocol",
            simple_value=layer4_proto,
        )
        obj.add_attribute(
            object_relation="count",
            simple_value=str(connections[conn]),
        )
        event.add_object(obj)

    # Every DNS record is added as a MISP object
    for dns in dns_records:
        queried_domain, dns_answer, record_type = dns
        obj = MISPObject(name="dns-record")
        obj.add_attribute(
            object_relation="queried-domain",
            simple_value=queried_domain,
        )
        obj.add_attribute(
            object_relation=f"{record_type.lower()}-record",
            simple_value=dns_answer,
        )
        event.add_object(obj)
    
    # Add the python file
    event.add_attribute(
        category="External analysis",
        type="attachment",
        value=os.path.basename(python_file),
        data=base64.b64encode(open(python_file, "rb").read()).decode(),
        comment="This is the Python script used for analysis",
    )

    created = misp.add_event(event, pythonify=True)
    print(f"Created MISP event with ID {created.id}")


def pcap_to_misp(misp, pcap_file, python_file):
    print(compute_file_hash(pcap_file))
    connections, dns_records, packet_count = parse_pcap(pcap_file)

    print(connections)
    print(dns_records)

    create_misp_event(misp, connections, dns_records, pcap_file, packet_count, python_file)
