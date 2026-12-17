"""Probe disposable native receivers using their advertised TLS leaf fingerprints."""

import argparse
import hashlib
import hmac
import http.client
import re
import ssl

from test_v2_contract import parse_canonical


def check_receiver(host, port, fingerprint):
    if not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
        raise ValueError("Expected a lowercase SHA-256 TLS leaf fingerprint")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    connection = http.client.HTTPSConnection(host, port, timeout=5, context=context)
    try:
        connection.connect()
        actual = hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest()
        if not hmac.compare_digest(actual, fingerprint):
            raise ValueError("TLS leaf does not match the expected fingerprint")
        connection.request("GET", "/v2/capabilities", headers={"Accept-Encoding": "identity"})
        with connection.getresponse() as response:
            if response.status != 200:
                raise ValueError(f"Expected v2 capabilities, got HTTP {response.status}")
            lengths = response.headers.get_all("Content-Length", [])
            if (response.version != 11 or len(lengths) != 1
                    or not re.fullmatch(r"[0-9]{1,4}", lengths[0])
                    or not 1 <= int(lengths[0]) <= 4096
                    or "Transfer-Encoding" in response.headers or "Content-Encoding" in response.headers):
                raise ValueError("Invalid v2 response framing")
            body = response.read()
            if len(body) != int(lengths[0]):
                raise ValueError("Truncated v2 capabilities")
            capabilities = parse_canonical(body)
            if (not isinstance(capabilities, dict) or set(capabilities) != {"versions", "features"}
                    or capabilities["versions"] != [2] or not isinstance(capabilities["features"], list)
                    or not all(isinstance(feature, str) for feature in capabilities["features"])
                    or not {"mutual-p256", "manifest", "receipts"}.issubset(capabilities["features"])):
                raise ValueError("Missing required v2 capabilities")
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host")
    parser.add_argument("port", type=int)
    parser.add_argument("fingerprint")
    args = parser.parse_args()
    try:
        check_receiver(args.host, args.port, args.fingerprint)
    except (OSError, ValueError, http.client.HTTPException) as error:
        parser.exit(1, f"FAIL {args.host}:{args.port} {error}\n")
    print(f"PASS {args.host}:{args.port} pinned HTTPS and revision 2 capabilities")


if __name__ == "__main__":
    main()
