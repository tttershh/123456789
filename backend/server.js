const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

/*
 * Простейший HTTP‑сервер для API интернет‑кондитерской. Он не требует
 * сторонних зависимостей и работает на нативном модуле http, чтобы
 * обеспечить максимальную совместимость в условиях отсутствия доступа
 * к npm. Сервер реализует три маршрута:
 *   • GET /api/products — возвращает список всех товаров из файла products.json
 *   • GET /api/products/:id — возвращает товар по идентификатору
 *   • POST /api/orders — принимает заказ и возвращает подтверждение
 */

const PORT = process.env.PORT || 3001;

// Путь к файлу с данными продуктов
const productsPath = path.join(__dirname, 'data', 'products.json');

// Загружаем и кэшируем продукты при запуске. В реальном приложении
// данные могут храниться в базе и обновляться динамически.
function loadProducts() {
  const raw = fs.readFileSync(productsPath, 'utf8');
  return JSON.parse(raw);
}

// Загружаем продукты в переменную. Если файл изменится, перезапустите сервер.
const products = loadProducts();

// Путь к файлу с пользователями
const usersPath = path.join(__dirname, 'data', 'users.json');

// Загрузка пользователей из файла
function loadUsers() {
  try {
    const raw = fs.readFileSync(usersPath, 'utf8');
    return JSON.parse(raw);
  } catch (err) {
    // Если файла нет, возвращаем пустой массив
    return [];
  }
}

function saveUsers(users) {
  fs.writeFileSync(usersPath, JSON.stringify(users, null, 2), 'utf8');
}

// Генерация и проверка JWT
const JWT_SECRET = process.env.JWT_SECRET || 'very_secret_key';

function base64url(str) {
  return Buffer.from(str).toString('base64url');
}

function signToken(payload) {
  const header = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = base64url(JSON.stringify(payload));
  const signature = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${body}`)
    .digest('base64url');
  return `${header}.${body}.${signature}`;
}

function verifyToken(token) {
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, signature] = parts;
  const expectedSig = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${body}`)
    .digest('base64url');
  if (signature !== expectedSig) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    return payload;
  } catch (err) {
    return null;
  }
}

// Общие заголовки CORS для всех ответов
const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  // Разрешаем методы GET, POST, PUT и preflight OPTIONS
  'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  'Content-Type': 'application/json; charset=utf-8',
};

const server = http.createServer((req, res) => {
  const { method, url } = req;

  // Обработка preflight запросов
  if (method === 'OPTIONS') {
    res.writeHead(204, corsHeaders);
    return res.end();
  }

  // GET /api/products
  if (url === '/api/products' && method === 'GET') {
    res.writeHead(200, corsHeaders);
    return res.end(JSON.stringify(products));
  }

  // GET /api/products/:id
  if (url.startsWith('/api/products/') && method === 'GET') {
    const idStr = url.split('/').pop();
    const id = parseInt(idStr, 10);
    const product = products.find((p) => p.id === id);
    if (!product) {
      res.writeHead(404, corsHeaders);
      return res.end(JSON.stringify({ error: 'Product not found' }));
    }
    res.writeHead(200, corsHeaders);
    return res.end(JSON.stringify(product));
  }

  // POST /api/orders
  if (url === '/api/orders' && method === 'POST') {
    // Защищённый маршрут: требуется JWT
    const authHeader = req.headers['authorization'] || req.headers['Authorization'];
    const token = authHeader && authHeader.startsWith('Bearer ')
      ? authHeader.slice(7)
      : null;
    const userPayload = verifyToken(token);
    if (!userPayload) {
      res.writeHead(401, corsHeaders);
      return res.end(JSON.stringify({ error: 'Unauthorized' }));
    }
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
      // Ограничиваем размер тела 1 МБ
      if (body.length > 1e6) req.connection.destroy();
    });
    req.on('end', () => {
      let order;
      try {
        order = JSON.parse(body || '{}');
      } catch (err) {
        res.writeHead(400, corsHeaders);
        return res.end(JSON.stringify({ error: 'Invalid JSON' }));
      }
      // Здесь можно сохранить заказ в файл или базу данных
      console.log('Order received:', order);
      res.writeHead(201, corsHeaders);
      return res.end(JSON.stringify({ message: 'Order received', order, user: userPayload.username }));
    });
    return;
  }

  // POST /api/register
  if (url === '/api/register' && method === 'POST') {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
      if (body.length > 1e6) req.connection.destroy();
    });
    req.on('end', () => {
      let credentials;
      try {
        credentials = JSON.parse(body || '{}');
      } catch (err) {
        res.writeHead(400, corsHeaders);
        return res.end(JSON.stringify({ error: 'Invalid JSON' }));
      }
      const { username, password } = credentials;
      if (!username || !password) {
        res.writeHead(400, corsHeaders);
        return res.end(JSON.stringify({ error: 'Username and password required' }));
      }
      const users = loadUsers();
      if (users.some((u) => u.username === username)) {
        res.writeHead(409, corsHeaders);
        return res.end(JSON.stringify({ error: 'User already exists' }));
      }
      const hashed = crypto.createHash('sha256').update(password).digest('hex');
      const newUser = { id: users.length + 1, username, password: hashed };
      users.push(newUser);
      saveUsers(users);
      // Генерируем токен
      const token = signToken({ id: newUser.id, username });
      res.writeHead(201, corsHeaders);
      return res.end(JSON.stringify({ message: 'User registered', token }));
    });
    return;
  }

  // POST /api/login
  if (url === '/api/login' && method === 'POST') {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
      if (body.length > 1e6) req.connection.destroy();
    });
    req.on('end', () => {
      let credentials;
      try {
        credentials = JSON.parse(body || '{}');
      } catch (err) {
        res.writeHead(400, corsHeaders);
        return res.end(JSON.stringify({ error: 'Invalid JSON' }));
      }
      const { username, password } = credentials;
      if (!username || !password) {
        res.writeHead(400, corsHeaders);
        return res.end(JSON.stringify({ error: 'Username and password required' }));
      }
      const users = loadUsers();
      const hashed = crypto.createHash('sha256').update(password).digest('hex');
      const user = users.find((u) => u.username === username && u.password === hashed);
      if (!user) {
        res.writeHead(401, corsHeaders);
        return res.end(JSON.stringify({ error: 'Invalid credentials' }));
      }
      const token = signToken({ id: user.id, username });
      res.writeHead(200, corsHeaders);
      return res.end(JSON.stringify({ message: 'Login successful', token }));
    });
    return;
  }

  // PUT /api/user — обновление данных текущего пользователя (имя и/или пароль)
  if (url === '/api/user' && method === 'PUT') {
    // Проверяем токен авторизации
    const authHeader = req.headers['authorization'] || req.headers['Authorization'];
    const token = authHeader && authHeader.startsWith('Bearer ')
      ? authHeader.slice(7)
      : null;
    const payload = verifyToken(token);
    if (!payload) {
      res.writeHead(401, corsHeaders);
      return res.end(JSON.stringify({ error: 'Unauthorized' }));
    }
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
      if (body.length > 1e6) req.connection.destroy();
    });
    req.on('end', () => {
      let data;
      try {
        data = JSON.parse(body || '{}');
      } catch (err) {
        res.writeHead(400, corsHeaders);
        return res.end(JSON.stringify({ error: 'Invalid JSON' }));
      }
      const { username: newUsername, password: newPassword } = data;
      if (!newUsername && !newPassword) {
        res.writeHead(400, corsHeaders);
        return res.end(JSON.stringify({ error: 'Nothing to update' }));
      }
      const users = loadUsers();
      const user = users.find((u) => u.id === payload.id);
      if (!user) {
        res.writeHead(404, corsHeaders);
        return res.end(JSON.stringify({ error: 'User not found' }));
      }
      // Проверяем уникальность имени, если новое имя задано и отличается
      if (newUsername && newUsername !== user.username) {
        if (users.some((u) => u.username === newUsername)) {
          res.writeHead(409, corsHeaders);
          return res.end(JSON.stringify({ error: 'Username already exists' }));
        }
        user.username = newUsername;
      }
      // Если задан пароль, хэшируем его
      if (newPassword) {
        user.password = crypto.createHash('sha256').update(newPassword).digest('hex');
      }
      // Сохраняем обновления
      saveUsers(users);
      // Генерируем новый токен с обновлённым именем
      const newToken = signToken({ id: user.id, username: user.username });
      res.writeHead(200, corsHeaders);
      return res.end(JSON.stringify({ message: 'User updated', token: newToken, username: user.username }));
    });
    return;
  }

  // Неизвестный маршрут
  res.writeHead(404, corsHeaders);
  res.end(JSON.stringify({ error: 'Not found' }));
});

server.listen(PORT, () => {
  console.log(`Backend API running on port ${PORT}`);
});