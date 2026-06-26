A simple automation tool to send PCAP info to MISP events.

Uploads an event to MISP with the following data extracted from a PCAP file:
- Network connections (TCP/UDP)
    - Source IP and port
    - Destination IP and port
    - Protocol layer 3 and 4
    - Count of same connections
- DNS records
    - Queried domain
    - Resolved data

The tool also uploads the original PCAP file and the Python script used for analysis as attachments to the MISP event.

