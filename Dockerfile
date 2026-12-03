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

# 使用非 root 用户运行并预建持久化数据目录（存放白名单等状态）
RUN mkdir -p /app/data \
    && useradd --create-home --shell /usr/sbin/nologin bot \
    && chown -R bot:bot /app
USER bot

EXPOSE 8080

ENTRYPOINT ["python", "qq_bot.py"]
