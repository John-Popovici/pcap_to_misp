
from pymisp import PyMISP

from pcap_to_misp import pcap_to_misp


if __name__ == "__main__":
    misp = PyMISP(
        url="URL_HERE",
        key="KEY_HERE",
        ssl=False,
    )
    pcap_file = "2025-05-12-infection-traffic-from-unidentified-malware.pcap"
    python_file = "pcap_to_misp.py"

    pcap_to_misp(misp, pcap_file, python_file)