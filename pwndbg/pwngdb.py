#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
reimplement angelboy's Pwngdb with pwndbg library

https://github.com/scwuaptx/Pwngdb
"""
from __future__ import absolute_import
from __future__ import division
from __future__ import print_function
from __future__ import unicode_literals

import re
import struct
import subprocess

import gdb

import pwndbg.aglib.arch
import pwndbg.aglib.proc
import pwndbg.search
from pwndbg.color import message

def to_int(val):
    try:
        return int(str(val), 0)
    except:
        return val

def procmap():
    with open("/proc/{}/maps".format(pwndbg.aglib.proc.pid), "r") as maps:
        return maps.read()

def get_base(mapname):
    map_pattern = {
        'libc': '.*libc.*\.so',
        'heap': '.*heap\]',
        'ld': '.*ld.*\.so'
    }

    if mapname not in map_pattern.keys():
        print(message.error('get_base failed: {} unsupported'.format(mapname)))
        return 0

    data = re.search(map_pattern[mapname], procmap())
    if not data:
        print(message.error('get_base failed: {} not found'.format(mapname)))
        return 0

    addr = data.group().split("-")[0]
    gdb.execute('set ${}={}'.format(mapname, hex(int(addr, 16))))
    return int(addr, 16)

def codeaddr(): # ret (start, end)
    pat = ".*" + pwndbg.aglib.proc.exe
    data = re.findall(pat, procmap())
    if not data:
        return (0, 0)

    codebaseaddr = data[0].split("-")[0]
    codeend = data[0].split("-")[1].split()[0]
    gdb.execute("set $code={}".format(hex(int(codebaseaddr, 16))))
    return (int(codebaseaddr, 16), int(codeend, 16))

def getoff(symbol):
    libc = get_base('libc')
    symbol = to_int(symbol)

    if isinstance(symbol, int):
        return symbol - libc
    else:
        try:
            data = gdb.execute("x/x " + symbol, to_string=True)
            if "No symbol" in data:
                return -1
            else:
                symaddr = int(re.search("0x.*[0-9a-f] ", data).group()[:-1], 16)
                return symaddr - libc
        except:
            return -1

def iscplus():
    return "CXX" in subprocess.check_output("readelf -s {}".format(pwndbg.aglib.proc.exe), shell=True).decode("utf8")

def searchcall(symbol):
    procname = pwndbg.aglib.proc.exe
    cmd = "objdump -d -M intel {} {}".format("--demangle" if iscplus() else "", procname)
    cmd += "| grep 'call.*{}@plt'".format(symbol)
    try:
        return subprocess.check_output(cmd, shell=True).decode("utf8").strip("\n")
    except:
        return -1

def ispie():
    result = subprocess.check_output("readelf -h {}".format(pwndbg.aglib.proc.exe), shell=True).decode("utf8")
    return True if re.search("DYN", result) else False
