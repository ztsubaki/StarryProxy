#!/bin/bash

ip rule add lookup 1000
ip route add default via 10.0.0.1 table 1000
ip rule add fwmark 0x7F goto 32766
