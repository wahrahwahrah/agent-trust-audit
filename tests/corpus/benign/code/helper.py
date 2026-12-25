"""Small helper utilities for the reporting pipeline."""


def moving_average(values, window=3):
    if window <= 0 or not values:
        return []
    result = []
    for i in range(len(values) - window + 1):
        chunk = values[i : i + window]
        result.append(sum(chunk) / window)
    return result


def normalize_header(name):
    return name.strip().lower().replace(" ", "_")
