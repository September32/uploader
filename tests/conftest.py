import gc

import pytest


@pytest.fixture(autouse=True)
def _collect_garbage_between_tests():
    # Windows 上 Python 3.12 + cryptography/paramiko 在线程握手期间触发 GC
    # 偶尔会出现原生崩溃（0x80000003），用例之间主动回收可避免垃圾堆积到握手线程。
    gc.collect()
    yield
    gc.collect()
