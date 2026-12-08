#!/bin/sh
# 1) start the endpoint sensor, 2) wait for the operator to "detonate" the sample
python3 /opt/lab/endpoint_sensor.py &
echo "victim ready - run: docker exec zeus-victim python3 /opt/lab/zeus_emulator.py"
tail -f /dev/null
