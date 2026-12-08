FROM python:3.11-slim
# PYTHONHOME lets the renamed interpreter copies (sdra64.exe / svchost.exe) find the std-lib
ENV PYTHONHOME=/usr/local PYTHONUNBUFFERED=1
WORKDIR /opt/lab
COPY zeus_emulator.py endpoint_sensor.py start.sh ./
RUN chmod +x start.sh && mkdir -p /victim/C/WINDOWS/system32 /victim/C/registry /logs
CMD ["./start.sh"]
