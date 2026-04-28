#!/usr/bin/env python3

import csv
import json
import argparse
import ipaddress
from pathlib import Path
from pycomm3 import LogixDriver


# --- Input type detection ---

def detect_input_type(source):
    source = str(source).strip()

    try:
        network = ipaddress.ip_network(source, strict=False)
        if '/' in source:
            host_count = network.num_addresses - 2
            return ('cidr_range', f'{source} ({max(host_count, 0)} usable hosts)')
    except ValueError:
        pass

    try:
        ipaddress.ip_address(source)
        return ('single_ip', source)
    except ValueError:
        pass

    path = Path(source)
    if path.exists():
        suffix = path.suffix.lower()
        size = path.stat().st_size
        type_map = {
            '.txt':  'txt_file',
            '.csv':  'csv_file',
            '.json': 'json_file',
        }
        if suffix in type_map:
            return (type_map[suffix], f'{path.name} ({size} bytes)')
        else:
            return ('unknown_file', f'{path.name} (unsupported extension: {suffix})')

    return ('unknown', source)


def describe_input(source):
    input_type, detail = detect_input_type(source)

    labels = {
        'single_ip':    'Single IP address',
        'cidr_range':   'CIDR range',
        'txt_file':     'Text file',
        'csv_file':     'CSV file',
        'json_file':    'JSON file',
        'unknown_file': 'Unknown file type',
        'unknown':      'Unrecognized input',
    }

    label = labels.get(input_type, 'Unknown')
    print(f"[Input] {label}: {detail}")
    return input_type


# --- Parsers ---

def parse_ips_from_txt(filepath):
    ips = []
    with open(filepath) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#'):
                ips.append(line)
    return ips


def parse_ips_from_csv(filepath):
    ips = []
    with open(filepath) as f:
        reader = csv.DictReader(f)
        ip_column = None
        for col in reader.fieldnames:
            if col.strip().lower() in ('ip', 'ip_address', 'host', 'address'):
                ip_column = col
                break
        if not ip_column:
            raise ValueError(
                f"No IP column found in {filepath}. "
                f"Expected one of: ip, ip_address, host, address"
            )
        for row in reader:
            val = row[ip_column].strip()
            if val:
                ips.append(val)
    return ips


def parse_ips_from_json(filepath):
    with open(filepath) as f:
        data = json.load(f)
    ips = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, str):
                ips.append(item.strip())
            elif isinstance(item, dict):
                for key in ('ip', 'ip_address', 'host', 'address'):
                    if key in item:
                        ips.append(str(item[key]).strip())
                        break
    return ips


def parse_ips_from_range(range_str):
    network = ipaddress.ip_network(range_str, strict=False)
    return [str(ip) for ip in network.hosts()]


# --- Loader ---

def load_ips(source):
    input_type = describe_input(source)

    if input_type == 'single_ip':
        print(f"  └─ 1 IP loaded")
        return [str(source).strip()]

    if input_type == 'cidr_range':
        ips = parse_ips_from_range(str(source).strip())
        print(f"  └─ {len(ips)} IP(s) loaded from range")
        return ips

    if input_type == 'txt_file':
        ips = parse_ips_from_txt(source)
        print(f"  └─ {len(ips)} IP(s) loaded from file")
        return ips

    if input_type == 'csv_file':
        ips = parse_ips_from_csv(source)
        print(f"  └─ {len(ips)} IP(s) loaded from file")
        return ips

    if input_type == 'json_file':
        ips = parse_ips_from_json(source)
        print(f"  └─ {len(ips)} IP(s) loaded from file")
        return ips

    raise ValueError(f"Cannot load IPs from input: {source}")


# --- Validation ---

def validate_ips(ips):
    valid, invalid = [], []
    for ip in ips:
        try:
            ipaddress.ip_address(ip)
            valid.append(ip)
        except ValueError:
            invalid.append(ip)

    if invalid:
        print(f"\n[Validation] Skipping {len(invalid)} invalid IP(s):")
        for ip in invalid:
            print(f"  x {ip}")

    print(f"[Validation] {len(valid)} valid IP(s) ready to scan\n")
    return valid


# --- Scanner ---

def scan_plc(ip, tags=False, timeout=5):
    try:
        with LogixDriver(ip, init_tags=tags) as plc:
            result = {
                'ip': ip,
                'reachable': True,
                'info': plc.info,
            }
            if tags:
                result['tags'] = [t.tag_name for t in plc.get_tag_list()]
            return result
    except Exception as e:
        return {
            'ip': ip,
            'reachable': False,
            'error': str(e)
        }


def print_result(result, show_tags=False):
    ip = result['ip']
    if result['reachable']:
        info = result['info']
        print(f"  + Responded")
        print(f"    Name:     {info.get('name', 'unknown')}")
        print(f"    Vendor:   {info.get('vendor', 'unknown')}")
        print(f"    Firmware: {info.get('revision', 'unknown')}")
        print(f"    Serial:   {info.get('serial', 'unknown')}")
        if show_tags and 'tags' in result:
            print(f"    Tags ({len(result['tags'])}):")
            for tag in result['tags']:
                print(f"      - {tag}")
    else:
        print(f"  x Unreachable: {result['error']}")


def save_results(results, output_path):
    path = Path(output_path)
    suffix = path.suffix.lower()

    if suffix == '.json':
        with open(path, 'w') as f:
            json.dump(results, f, indent=2)

    elif suffix == '.csv':
        with open(path, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['ip', 'reachable', 'name', 'vendor',
                             'firmware', 'serial', 'error'])
            for r in results:
                if r['reachable']:
                    info = r['info']
                    writer.writerow([
                        r['ip'], True,
                        info.get('name', ''),
                        info.get('vendor', ''),
                        info.get('revision', ''),
                        info.get('serial', ''),
                        ''
                    ])
                else:
                    writer.writerow([
                        r['ip'], False, '', '', '', '', r['error']
                    ])

    elif suffix == '.txt':
        with open(path, 'w') as f:
            for r in results:
                if r['reachable']:
                    info = r['info']
                    f.write(f"{r['ip']} | {info.get('name','?')} | "
                            f"{info.get('revision','?')} | "
                            f"{info.get('serial','?')}\n")
                else:
                    f.write(f"{r['ip']} | UNREACHABLE | {r['error']}\n")

    print(f"\n[Output] Results saved to {output_path}")


# --- CLI ---

def build_parser():
    parser = argparse.ArgumentParser(
        prog='plcscan',
        description='Scan Rockwell Automation PLCs via EtherNet/IP',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  plcscan 192.168.1.10
  plcscan 192.168.1.0/24
  plcscan targets.txt
  plcscan targets.csv
  plcscan targets.json
  plcscan 192.168.1.0/24 --tags
  plcscan targets.txt --output results.json
  plcscan targets.csv --output results.csv --tags
        """
    )

    parser.add_argument(
        'target',
        help='IP address, CIDR range, or path to .txt/.csv/.json file'
    )
    parser.add_argument(
        '--tags',
        action='store_true',
        help='Retrieve tag list from each reachable PLC'
    )
    parser.add_argument(
        '--output', '-o',
        metavar='FILE',
        help='Save results to file (.json, .csv, or .txt)'
    )
    parser.add_argument(
        '--timeout', '-t',
        type=int,
        default=5,
        metavar='SECONDS',
        help='Connection timeout per PLC (default: 5)'
    )
    parser.add_argument(
        '--quiet', '-q',
        action='store_true',
        help='Only print reachable PLCs'
    )

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    # load and validate
    raw_ips = load_ips(args.target)
    ips = validate_ips(raw_ips)

    if not ips:
        print("No valid IPs to scan. Exiting.")
        return

    print(f"Scanning {len(ips)} IP(s)...\n")
    print("-" * 40)

    results = []
    for i, ip in enumerate(ips, 1):
        print(f"[{i}/{len(ips)}] {ip}")
        result = scan_plc(ip, tags=args.tags, timeout=args.timeout)
        results.append(result)

        if result['reachable'] or not args.quiet:
            print_result(result, show_tags=args.tags)

    # summary
    reachable = sum(1 for r in results if r['reachable'])
    print("\n" + "-" * 40)
    print(f"Done: {reachable}/{len(ips)} PLC(s) responded")

    if args.output:
        save_results(results, args.output)


if __name__ == '__main__':
    main()