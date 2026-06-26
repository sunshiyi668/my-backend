const express = require('express');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const { createClient } = require('@supabase/supabase-js');

const app = express();
app.use(express.json());
app.use(cookieParser());

// ======================== 配置区 ========================
const JWT_SECRET = '7824b524a6ea7b1fe2398b996c46cfa891f252f2ea247da4c62d83e69b761e90';  // 生成命令：node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
const ADMIN_PASSWORD = '7s9kF2pR5gQ8bN3d7x';  // 自己设一个强密码

const SUPABASE_URL = 'https://https://fihyvfmqmknrkwgjbxxs.supabase.co/rest/v1/';
const SUPABASE_ANON_KEY = 'sb_publishable_DXbYKwzB6MLCAlQaKy26JQ_Y-H-MKFL';  // Supabase后台 Settings → API 里找

const supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY);

// ======================== 限流 ========================
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: '尝试次数过多，请15分钟后再试'
});

// ======================== 用户端接口 ========================

// 验证使用码
app.post('/api/verify-code', loginLimiter, async (req, res) => {
  const { code } = req.body;
  
  if (!code || code.length !== 18) {
    return res.status(400).json({ valid: false, message: '请输入18位使用码' });
  }
  
  const { data: record, error } = await supabase
    .from('access_codes')
    .select('*')
    .eq('code', code)
    .single();
  
  if (!record) {
    return res.status(400).json({ valid: false, message: '使用码无效' });
  }
  
  if (!record.is_active) {
    return res.status(400).json({ valid: false, message: '该使用码已被停用' });
  }
  
  const token = jwt.sign({ code: code, remark: record.remark }, JWT_SECRET, { expiresIn: '7d' });
  
  res.cookie('token', token, {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    maxAge: 7 * 24 * 60 * 60 * 1000
  });
  
  res.json({ valid: true, message: '验证成功' });
});

// 检查用户登录状态
app.get('/api/check-auth', (req, res) => {
  const token = req.cookies.token;
  if (!token) {
    return res.status(401).json({ authenticated: false });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    res.json({ authenticated: true, remark: decoded.remark });
  } catch (err) {
    res.clearCookie('token');
    res.status(401).json({ authenticated: false });
  }
});

// 获取文章内容
app.get('/api/article/:slug', async (req, res) => {
  const token = req.cookies.token;
  if (!token) {
    return res.status(401).json({ error: '未登录' });
  }
  try {
    jwt.verify(token, JWT_SECRET);
  } catch (err) {
    return res.status(401).json({ error: '登录已过期' });
  }
  
  const { slug } = req.params;
  const { data: article, error } = await supabase
    .from('articles')
    .select('*')
    .eq('slug', slug)
    .single();
  
  if (!article) {
    return res.status(404).json({ error: '文章不存在' });
  }
  res.json({ title: article.title, content: article.content });
});

// 用户登出
app.post('/api/logout', (req, res) => {
  res.clearCookie('token');
  res.json({ success: true });
});

// ======================== 管理员认证 ========================

function adminAuth(req, res, next) {
  const token = req.cookies.admin_token;
  if (!token) {
    return res.status(401).json({ error: '未登录' });
  }
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (decoded.role !== 'admin') {
      return res.status(403).json({ error: '无权限' });
    }
    next();
  } catch (err) {
    res.status(401).json({ error: '登录已过期' });
  }
}

// 管理后台登录
app.post('/api/admin/login', async (req, res) => {
  const { password } = req.body;
  if (password === ADMIN_PASSWORD) {
    const token = jwt.sign({ role: 'admin' }, JWT_SECRET, { expiresIn: '12h' });
    res.cookie('admin_token', token, {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      maxAge: 12 * 60 * 60 * 1000
    });
    res.json({ success: true });
  } else {
    res.status(401).json({ success: false, message: '密码错误' });
  }
});

// 检查管理员登录状态
app.get('/api/admin/check', adminAuth, (req, res) => {
  res.json({ authenticated: true });
});

// ======================== 管理后台接口 ========================

// 获取所有使用码
app.get('/api/admin/codes', adminAuth, async (req, res) => {
  const { data, error } = await supabase
    .from('access_codes')
    .select('*')
    .order('id');
  res.json(data);
});

// 添加使用码
app.post('/api/admin/codes', adminAuth, async (req, res) => {
  const { code, remark } = req.body;
  if (!code || code.length !== 18) {
    return res.status(400).json({ error: '请输入18位使用码' });
  }
  const { data, error } = await supabase
    .from('access_codes')
    .insert({ code, remark, is_active: true })
    .select();
  res.json({ success: true, data });
});

// 切换使用码状态
app.put('/api/admin/codes/:id/toggle', adminAuth, async (req, res) => {
  const { id } = req.params;
  const { is_active } = req.body;
  await supabase.from('access_codes').update({ is_active }).eq('id', id);
  res.json({ success: true });
});

// 删除使用码
app.delete('/api/admin/codes/:id', adminAuth, async (req, res) => {
  const { id } = req.params;
  await supabase.from('access_codes').delete().eq('id', id);
  res.json({ success: true });
});

// 获取所有文章
app.get('/api/admin/articles', adminAuth, async (req, res) => {
  const { data, error } = await supabase
    .from('articles')
    .select('*')
    .order('id', { ascending: false });
  res.json(data);
});

// 获取单篇文章
app.get('/api/admin/article/:id', adminAuth, async (req, res) => {
  const { id } = req.params;
  const { data, error } = await supabase
    .from('articles')
    .select('*')
    .eq('id', id)
    .single();
  res.json(data);
});

// 创建文章
app.post('/api/admin/articles', adminAuth, async (req, res) => {
  const { slug, title, content } = req.body;
  if (!slug || !title || !content) {
    return res.status(400).json({ error: '请填写完整信息' });
  }
  const { data: existing } = await supabase
    .from('articles')
    .select('slug')
    .eq('slug', slug)
    .single();
  if (existing) {
    return res.status(400).json({ error: '该别名已被使用' });
  }
  const { data, error } = await supabase
    .from('articles')
    .insert({ slug, title, content })
    .select();
  res.json({ success: true, data: data[0] });
});

// 更新文章
app.put('/api/admin/articles/:id', adminAuth, async (req, res) => {
  const { id } = req.params;
  const { slug, title, content } = req.body;
  const { data, error } = await supabase
    .from('articles')
    .update({ slug, title, content })
    .eq('id', id)
    .select();
  res.json({ success: true, data: data[0] });
});

// 删除文章
app.delete('/api/admin/articles/:id', adminAuth, async (req, res) => {
  const { id } = req.params;
  await supabase.from('articles').delete().eq('id', id);
  res.json({ success: true });
});

// ======================== 启动 ========================
const PORT = 3000;
app.listen(PORT, () => console.log(`✅ 后端运行在端口 ${PORT}`));