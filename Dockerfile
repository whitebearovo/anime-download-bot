FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Shanghai

WORKDIR /app

# 安装依赖（利用层缓存）
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# 仅复制运行时代码
COPY mikan_spider.py cloudreve_client.py qq_bot.py config.example.json ./

# 创建固定 UID/GID 的非 root 用户并预建持久化数据目录
RUN groupadd -g 1000 bot \
    && useradd -u 1000 -g 1000 --create-home --shell /usr/sbin/nologin bot \
    && mkdir -p /app/data \
    && chown -R bot:bot /app

EXPOSE 8080

# 启动时自动修正宿主机 bind-mount 的 /app/data 目录权限，随后降权为非 root 用户 bot 运行
ENTRYPOINT ["/bin/sh", "-c", "if [ \"$(id -u)\" = \"0\" ]; then mkdir -p /app/data && chown -R bot:bot /app/data 2>/dev/null || true; exec setpriv --reuid=bot --regid=bot --init-groups python qq_bot.py \"$@\"; else exec python qq_bot.py \"$@\"; fi", "--"]
