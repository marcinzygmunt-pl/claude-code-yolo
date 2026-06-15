FROM python:3.12-slim

# busybox-static + ping/nslookup: do piaskownicy chroot dla CMDi
RUN apt-get update && apt-get install -y --no-install-recommends busybox-static iputils-ping \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Jail dla CMDi: tylko busybox + dwie flagi (brak /app, backupów, cudzych plików)
RUN mkdir -p /jail/bin \
    && cp /bin/busybox /jail/bin/busybox \
    && for a in sh cat ls echo id uname ping nslookup; do ln -sf busybox /jail/bin/$a; done \
    && cp /app/jail_flag.txt /jail/flag.txt \
    && cp /app/jail_flag2.txt /jail/flag2.txt \
    && rm -f /app/jail_flag.txt /app/jail_flag2.txt

EXPOSE 5000
CMD ["python", "app.py"]
