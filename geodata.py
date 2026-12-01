"""Read selected Xray GeoSite/GeoIP categories from bounded protobuf data."""
from ipaddress import ip_address, ip_network
from baseline import require


def varint(data, offset):
    result = 0
    for shift in range(0, 70, 7):
        require(offset < len(data), 'GEO_TRUNCATED_VARINT')
        byte = data[offset]
        offset += 1
        require(shift != 63 or byte <= 1, 'GEO_VARINT_OVERFLOW')
        result |= (byte & 127) << shift
        if byte < 128:
            return result, offset
    raise RuntimeError('GEO_VARINT_OVERFLOW')


def fields(raw):
    data = memoryview(raw)
    offset = 0
    while offset < len(data):
        tag, offset = varint(data, offset)
        number, wire = divmod(tag, 8)
        require(0 < number < 2**29 and wire in (0, 1, 2, 5), 'GEO_BAD_FIELD')
        if wire == 0:
            value, offset = varint(data, offset)
        else:
            width = {1: 8, 5: 4}.get(wire)
            if wire == 2:
                width, offset = varint(data, offset)
            end = offset + width
            require(end <= len(data), 'GEO_TRUNCATED_FIELD')
            value = data[offset:end]
            offset = end
        yield number, wire, value


def selected_entries(data, wanted):
    found = {}
    for number, wire, body in fields(data):
        if (number, wire) != (1, 2):
            continue
        category = None
        for key, kind, value in fields(body):
            if (key, kind) == (1, 2):
                category = bytes(value).decode('ascii').lower()
                break
        if category not in wanted:
            continue
        require(category not in found, 'GEO_DUPLICATE_CATEGORY')
        found[category] = body
    require(set(found) == set(wanted), 'GEO_CATEGORY_MISSING')
    return found


def domains(data, wanted):
    output = {}
    for category, body in selected_entries(data, wanted).items():
        values = set()
        for key, wire, record in fields(body):
            if (key, wire) != (2, 2):
                continue
            entry = {(k, w): v for k, w, v in fields(record)}
            mode = entry.get((1, 0), 0)
            require(mode in (0, 1, 2, 3), 'GEO_UNKNOWN_DOMAIN_TYPE')
            if mode not in (2, 3):
                continue
            name = bytes(entry[(2, 2)]).decode('utf-8').lower().rstrip('.')
            name = name.encode('idna').decode('ascii')
            require(len(name) <= 253 and all(
                label and len(label) <= 63 and label[0].isalnum() and label[-1].isalnum()
                and all(c.isalnum() or c == '-' for c in label) for label in name.split('.')),
                'GEO_INVALID_DOMAIN')
            # Standalone TLD rules would classify entire zones.
            if '.' not in name:
                continue
            values.add(('full:' if mode == 3 else '') + name)
        require(values, 'GEO_EMPTY_DOMAIN_CATEGORY')
        output[category] = values
    return output


def networks(data, wanted):
    output = {}
    for category, body in selected_entries(data, wanted).items():
        values = set()
        for key, wire, record in fields(body):
            if (key, wire) == (3, 0):
                require(record == 0, 'GEO_INVERSE_CATEGORY')
            if (key, wire) != (2, 2):
                continue
            entry = {(k, w): v for k, w, v in fields(record)}
            addr = ip_address(bytes(entry[(1, 2)]))
            prefix = entry.get((2, 0), 0)
            if addr.version == 4:
                require(8 <= prefix <= 32, 'GEO_BROAD_OR_INVALID_IPV4')
                values.add(ip_network((addr, prefix), strict=False))
        require(values, 'GEO_EMPTY_IPV4_CATEGORY')
        output[category] = values
    return output
