# Руководство по развертыванию MarketFlow

Это руководство поможет развернуть MarketFlow в production окружении.

## Требования

- Node.js 14.x или выше
- npm 6.x или выше  
- Веб-сервер (Nginx или Apache) для reverse proxy
- SSL сертификат для HTTPS
- Не менее 512MB RAM
- 5GB дискового пространства

## Подготовка к развертыванию

### 1. Клонирование репозитория

```bash
git clone <your-repository-url>
cd mkptls
```

### 2. Установка зависимостей

```bash
npm ci --production
```

### 3. Настройка окружения

Создайте `.env` файл:

```bash
cp .env.example .env
```

Отредактируйте `.env`:

```env
PORT=3000
NODE_ENV=production
SESSION_SECRET=<generate-strong-random-string>
FORCE_HTTPS=true
```

Для генерации безопасного SESSION_SECRET:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

### 4. Инициализация базы данных

```bash
npm run db:migrate
```

### 5. Создание директории для загрузок

```bash
mkdir -p public/uploads
chmod 755 public/uploads
```

## Развертывание с PM2

PM2 - популярный процесс-менеджер для Node.js приложений.

### Установка PM2

```bash
npm install -g pm2
```

### Создание ecosystem.config.js

```javascript
module.exports = {
  apps: [{
    name: 'marketflow',
    script: './server.js',
    instances: 2,
    exec_mode: 'cluster',
    env_production: {
      NODE_ENV: 'production',
      PORT: 3000
    },
    error_file: './logs/err.log',
    out_file: './logs/out.log',
    log_date_format: 'YYYY-MM-DD HH:mm Z'
  }]
}
```

### Запуск приложения

```bash
pm2 start ecosystem.config.js --env production
pm2 save
pm2 startup
```

## Настройка Nginx как reverse proxy

Создайте конфигурацию Nginx (`/etc/nginx/sites-available/marketflow`):

```nginx
upstream marketflow {
    server localhost:3000;
    keepalive 64;
}

server {
    listen 80;
    server_name your-domain.com www.your-domain.com;
    return 301 https://$server_name$request_uri;
}

server {
    listen 443 ssl http2;
    server_name your-domain.com www.your-domain.com;

    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;
    
    # SSL настройки
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    ssl_prefer_server_ciphers on;

    # Gzip compression
    gzip on;
    gzip_types text/plain text/css application/json application/javascript text/xml application/xml;
    gzip_comp_level 6;

    # Размер загружаемых файлов
    client_max_body_size 10M;

    # Статические файлы
    location /uploads {
        alias /path/to/mkptls/public/uploads;
        expires 30d;
        add_header Cache-Control "public, immutable";
    }

    location /public {
        alias /path/to/mkptls/public;
        expires 30d;
        add_header Cache-Control "public";
    }

    # Проксирование к Node.js
    location / {
        proxy_pass http://marketflow;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_cache_bypass $http_upgrade;
    }

    # WebSocket для чатов
    location /socket.io/ {
        proxy_pass http://marketflow;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
    }
}
```

Активируйте конфигурацию:

```bash
sudo ln -s /etc/nginx/sites-available/marketflow /etc/nginx/sites-enabled/
sudo nginx -t
sudo systemctl reload nginx
```

## Получение SSL сертификата (Let's Encrypt)

```bash
sudo apt-get install certbot python3-certbot-nginx
sudo certbot --nginx -d your-domain.com -d www.your-domain.com
```

## Мониторинг и логи

### Просмотр логов PM2

```bash
pm2 logs marketflow
pm2 logs marketflow --lines 100
```

### Мониторинг

```bash
pm2 monit
```

### Автоматический перезапуск при сбое

PM2 автоматически перезапускает приложение при сбое.

## Резервное копирование

### База данных

```bash
# Создание бэкапа
cp marketplace.db marketplace-backup-$(date +%Y%m%d).db

# Автоматическое резервное копирование (добавьте в crontab)
0 2 * * * cd /path/to/mkptls && cp marketplace.db backups/marketplace-$(date +\%Y\%m\%d).db
```

### Загруженные файлы

```bash
# Бэкап директории uploads
tar -czf uploads-backup-$(date +%Y%m%d).tar.gz public/uploads/
```

## Обновление приложения

```bash
# Получение обновлений
git pull origin main

# Установка зависимостей
npm ci --production

# Применение миграций
npm run db:migrate

# Перезапуск
pm2 restart marketflow
```

## Безопасность

### Файрвол

```bash
# Разрешить только необходимые порты
sudo ufw allow 22/tcp    # SSH
sudo ufw allow 80/tcp    # HTTP
sudo ufw allow 443/tcp   # HTTPS
sudo ufw enable
```

### Регулярные обновления

```bash
# Обновление системных пакетов
sudo apt update && sudo apt upgrade -y

# Обновление Node.js зависимостей (проверяйте на безопасность)
npm audit
npm audit fix
```

## Проверка производительности

### Тестирование нагрузки

```bash
# Установка инструмента
npm install -g autocannon

# Тест нагрузки
autocannon -c 100 -d 30 https://your-domain.com
```

## Устранение неполадок

### Приложение не запускается

```bash
# Проверка логов
pm2 logs marketflow --err

# Проверка порта
sudo netstat -tlnp | grep 3000

# Проверка прав доступа к файлам
ls -la /path/to/mkptls
```

### Высокое использование памяти

```bash
# Мониторинг памяти
pm2 monit

# Увеличение количества инстансов
pm2 scale marketflow 4
```

### Проблемы с базой данных

```bash
# Проверка целостности
sqlite3 marketplace.db "PRAGMA integrity_check;"

# Восстановление из бэкапа
cp marketplace-backup-YYYYMMDD.db marketplace.db
pm2 restart marketflow
```

## Дополнительные рекомендации

1. **Регулярно создавайте резервные копии**
2. **Мониторьте логи на наличие ошибок**
3. **Используйте отдельный домен для админ-панели**
4. **Настройте уведомления о сбоях (email, Slack)**
5. **Регулярно обновляйте зависимости**
6. **Используйте CDN для статических файлов**

---

Если возникнут вопросы, обращайтесь в Issues репозитория.
