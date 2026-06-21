import time


class Timer:

    def __init__(self, label='Operation'):
        self.label = label
        self.elapsed = 0.0

    def __enter__(self):
        self.start = time.perf_counter()
        return self

    def __exit__(self, *args):
        self.elapsed = time.perf_counter() - self.start

    @property
    def ms(self):
        return self.elapsed * 1000

    def __str__(self):
        return f'{self.label}: {self.ms:.3f} ms'


def print_header(title: str, width: int = 70):
    print('\n' + '=' * width)
    print(f'  {title}')
    print('=' * width)


def print_result(label: str, value: str, indent: int = 2):
    print(f'{" " * indent}{label}: {value}')


def print_hex(label: str, data: bytes, max_bytes: int = 16, indent: int = 2):
    hex_str = data.hex()
    if len(data) > max_bytes:
        hex_str = hex_str[:max_bytes * 2] + '...'
    print(f'{" " * indent}{label}: {hex_str}')