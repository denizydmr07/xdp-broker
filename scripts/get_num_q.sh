#!/usr/bin/env bash

ls /sys/class/net/lo/queues/ | grep rx | wc -l
ls ~/xdp-broker/scripts | grep xdp | wc -l