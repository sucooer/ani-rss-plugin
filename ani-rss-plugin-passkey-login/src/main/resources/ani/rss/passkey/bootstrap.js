(function () {
  'use strict';
  if (window.__aniRssPasskeyBootstrap) {
    return;
  }
  window.__aniRssPasskeyBootstrap = true;

  var BASE = '/api/passkey';
  var statusCache = null;
  var statusAt = 0;
  var loginInjecting = false;
  var security = null;

  function sleep(ms) {
    return new Promise(function (resolve) {
      setTimeout(resolve, ms);
    });
  }

  function b64urlToBuf(value) {
    var s = String(value).replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) {
      s += '=';
    }
    var bin = atob(s);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function bufToB64url(buf) {
    var bytes = new Uint8Array(buf);
    var bin = '';
    for (var i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function isWebAuthnSupported() {
    return !!(window.isSecureContext && window.PublicKeyCredential
      && navigator.credentials && typeof navigator.credentials.create === 'function'
      && typeof navigator.credentials.get === 'function');
  }

  /**
   * Chromium 在通行密钥提供程序（如 Bitwarden 扩展）未弹出、未响应或异常时，
   * 会返回 UnknownError / "Something went wrong."；可自动重试一次。
   */
  function isTransientCredentialError(err) {
    if (!err) {
      return false;
    }
    if (err.name === 'UnknownError' || err.name === 'NotReadableError') {
      return true;
    }
    return /something went wrong/i.test(String(err.message || ''));
  }

  function isPendingRequestError(err) {
    return !!(err && /already pending/i.test(String(err.message || '')));
  }

  function toast(message, type) {
    if (!document.body) {
      return;
    }
    var color = type === 'error' ? '#f56c6c' : (type === 'success' ? '#67c23a' : '#409eff');
    var box = document.getElementById('arpk-toasts');
    if (!box) {
      box = document.createElement('div');
      box.id = 'arpk-toasts';
      box.style.cssText = 'position:fixed;top:22px;left:50%;transform:translateX(-50%);z-index:99999;display:flex;flex-direction:column;gap:8px;align-items:center;pointer-events:none';
      document.body.appendChild(box);
    }
    var item = document.createElement('div');
    item.textContent = message;
    item.style.cssText = 'max-width:82vw;padding:10px 16px;border-radius:8px;color:#fff;font-size:14px;line-height:1.5;word-break:break-word;background:' + color + ';box-shadow:0 8px 24px rgba(0,0,0,.28)';
    box.appendChild(item);
    setTimeout(function () {
      item.style.transition = 'opacity .3s';
      item.style.opacity = '0';
      setTimeout(function () {
        if (item.parentNode) {
          item.parentNode.removeChild(item);
        }
      }, 350);
    }, 3200);
  }

  function currentAuthToken() {
    try {
      return localStorage.getItem('authorization') || '';
    } catch (e) {
      return '';
    }
  }

  function apiCall(path, method, body) {
    var headers = {};
    var token = currentAuthToken();
    if (token) {
      headers['Authorization'] = token;
    }
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    return fetch(BASE + '/api' + path, {
      method: method,
      headers: headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: 'no-store'
    })
      .then(function (res) {
        return res.json().catch(function () {
          return {code: res.status, message: '响应解析失败（HTTP ' + res.status + '）'};
        });
      })
      .then(function (json) {
        if (!json || json.code !== 200) {
          var err = new Error((json && json.message) || '请求失败');
          err.code = json && json.code;
          throw err;
        }
        return json.data;
      });
  }

  function getStatus(force) {
    var now = Date.now();
    if (!force && statusCache && now - statusAt < 10000) {
      return Promise.resolve(statusCache);
    }
    return fetch(BASE + '/api/status', {cache: 'no-store'})
      .then(function (res) {
        return res.json();
      })
      .then(function (json) {
        if (json && json.code === 200 && json.data) {
          statusCache = json.data;
          statusAt = Date.now();
          return statusCache;
        }
        return null;
      })
      .catch(function () {
        return null;
      });
  }

  /* ============================ 登录页按钮 ============================ */

  function loginWithPasskey(button) {
    if (!isWebAuthnSupported()) {
      toast('通行密钥需要 HTTPS 或 localhost 环境，且当前浏览器需支持 WebAuthn', 'error');
      return;
    }
    var original = button.innerHTML;
    button.disabled = true;
    button.style.opacity = '0.7';
    button.innerHTML = '<span aria-hidden="true">⏳</span><span>等待通行密钥验证...</span>';

    fetch(BASE + '/api/login/options', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: '{}',
      cache: 'no-store'
    })
      .then(function (res) {
        return res.json();
      })
      .then(function (json) {
        if (!json || json.code !== 200 || !json.data) {
          throw new Error((json && json.message) || '获取登录选项失败');
        }
        var pk = json.data;
        var publicKey = {
          challenge: b64urlToBuf(pk.challenge),
          rpId: pk.rpId,
          timeout: pk.timeout || 180000,
          userVerification: pk.userVerification || 'preferred',
          allowCredentials: (pk.allowCredentials || []).map(function (c) {
            return {type: c.type || 'public-key', id: b64urlToBuf(c.id), transports: c.transports};
          })
        };
        return navigator.credentials.get({publicKey: publicKey});
      })
      .then(function (cred) {
        if (!cred) {
          throw new Error('未获取到通行密钥凭据');
        }
        var r = cred.response;
        var payload = {
          id: cred.id,
          rawId: bufToB64url(cred.rawId),
          type: cred.type,
          response: {
            clientDataJSON: bufToB64url(r.clientDataJSON),
            authenticatorData: bufToB64url(r.authenticatorData),
            signature: bufToB64url(r.signature),
            userHandle: r.userHandle ? bufToB64url(r.userHandle) : undefined
          }
        };
        return fetch(BASE + '/api/login/verify', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify(payload),
          cache: 'no-store'
        }).then(function (res) {
          return res.json();
        });
      })
      .then(function (json) {
        if (!json || json.code !== 200 || !json.data || !json.data.token) {
          throw new Error((json && json.message) || '通行密钥验证失败');
        }
        localStorage.setItem('authorization', json.data.token);
        toast('登录成功，正在进入 ANI-RSS...', 'success');
        setTimeout(goHome, 300);
      })
      .catch(function (err) {
        if (isTransientCredentialError(err)) {
          toast('浏览器或密码管理器扩展未响应（Something went wrong.），请点开并解锁 Bitwarden 等扩展后重试', 'error');
        } else if (isPendingRequestError(err)) {
          toast('上一次通行密钥请求仍在等待浏览器响应，请先取消浏览器弹窗后再试', 'error');
        } else if (err && err.name === 'NotAllowedError') {
          toast('已取消通行密钥验证，或当前设备没有可用的通行密钥', 'error');
        } else if (err && err.name === 'InvalidStateError') {
          toast('未找到可用的通行密钥', 'error');
        } else {
          toast((err && err.message) || String(err), 'error');
        }
        button.disabled = false;
        button.style.opacity = '';
        button.innerHTML = original;
      });
  }

  function goHome() {
    // 第三方 WebUI（如 acg）的 /login 是公开路由，已登录 reload 仍停在登录页，
    // 必须显式跳回首页；官方 UI 跳首页同样成立。
    if (location.pathname === '/' && !/login/i.test(location.hash || '')) {
      location.reload();
    } else {
      location.replace('/');
    }
  }

  function findLoginTarget(ignoreToken) {
    var official = document.querySelector('#login-page .login-form');
    if (official) {
      return {container: official, anchor: null};
    }
    // 第三方 WebUI 通用兜底：未登录时找密码框所在表单/容器
    if (!ignoreToken && currentAuthToken()) {
      return null;
    }
    var passwords = document.querySelectorAll('input[type="password"]');
    for (var i = 0; i < passwords.length; i++) {
      var pwd = passwords[i];
      if (pwd.offsetParent === null && pwd.getClientRects().length === 0) {
        continue;
      }
      if ((pwd.getAttribute('autocomplete') || '') === 'new-password') {
        continue;
      }
      var node = pwd;
      for (var depth = 0; depth < 8 && node && node !== document.body; depth++) {
        node = node.parentElement;
        if (!node) {
          break;
        }
        var buttons = node.querySelectorAll('button, [role="button"], input[type="submit"]');
        var loginBtn = null;
        for (var j = 0; j < buttons.length; j++) {
          var text = (buttons[j].textContent || buttons[j].value || '').replace(/\s+/g, '');
          if (/登录|登入|login|signin/i.test(text)) {
            loginBtn = buttons[j];
            break;
          }
        }
        var hasUser = node.querySelector('input[type="text"], input:not([type]), input[autocomplete="username"]');
        if (loginBtn && hasUser) {
          return {container: node, anchor: loginBtn};
        }
        if (node.tagName === 'FORM' && hasUser) {
          return {container: node, anchor: loginBtn};
        }
      }
    }
    return null;
  }

  function injectLoginButton() {
    // 已有 token 却停在登录页（第三方 WebUI 不自动跳转）：直接进首页，
    // 否则登录页既进不去、通行密钥按钮也因已有 token 不再出现。
    if (currentAuthToken()
        && (/\/login\/?$/.test(location.pathname) || /login/i.test(location.hash || ''))
        && findLoginTarget(true)) {
      goHome();
      return;
    }
    var target = findLoginTarget();
    if (!target || target.container.querySelector('.arpk-login-wrap') || loginInjecting) {
      return;
    }
    loginInjecting = true;
    getStatus(false).then(function (st) {
      loginInjecting = false;
      if (!st || !st.enabled || !(Number(st.count) > 0)) {
        return;
      }
      var current = findLoginTarget();
      if (!current || current.container.querySelector('.arpk-login-wrap')) {
        return;
      }
      var wrap = document.createElement('div');
      wrap.className = 'arpk-login-wrap';
      wrap.style.cssText = 'margin-top:14px;width:100%';
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'arpk-login-btn el-button el-button--default el-button--large';
      btn.style.cssText = 'width:100%;height:44px;display:inline-flex;align-items:center;justify-content:center;gap:8px;font-size:15px;border-radius:10px;cursor:pointer;background:transparent;color:inherit;border:1px solid rgba(128,128,128,.45);';
      btn.innerHTML = '<span aria-hidden="true" style="font-size:17px;line-height:1">🔑</span><span>使用通行密钥登录</span>';
      btn.addEventListener('click', function () {
        loginWithPasskey(btn);
      });
      wrap.appendChild(btn);
      if (current.anchor && current.anchor.parentNode
          && current.container.contains(current.anchor)
          && current.anchor.parentNode !== current.container) {
        current.anchor.parentNode.insertAdjacentElement('afterend', wrap);
      } else if (current.anchor && current.anchor.parentNode === current.container) {
        current.anchor.insertAdjacentElement('afterend', wrap);
      } else {
        current.container.appendChild(wrap);
      }
    });
  }

  /* ============================ 设置 → 安全 页内嵌管理 ============================ */

  var SECURITY_CSS = [
    '.arpk-block { padding: 16px 18px; border-radius: 12px; border: 1px solid var(--app-border, rgba(128,128,128,.2)); background: var(--el-fill-color-lighter, rgba(128,128,128,.08)); display: flex; flex-direction: column; gap: 14px; }',
    '.arpk-block-heading { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding-bottom: 12px; border-bottom: 1px solid var(--app-border, rgba(128,128,128,.2)); }',
    '.arpk-block-heading h4 { margin: 0; font-size: 14px; font-weight: 650; color: var(--el-text-color-primary, inherit); }',
    '.arpk-block-heading p { margin: 3px 0 0; font-size: 12px; color: var(--el-text-color-secondary, #909399); }',
    '.arpk-alert { padding: 9px 12px; border-radius: 9px; font-size: 13px; line-height: 1.55; border: 1px solid var(--app-border, rgba(128,128,128,.2)); background: var(--app-surface, transparent); color: var(--el-text-color-primary, inherit); word-break: break-word; }',
    '.arpk-alert.error { color: var(--el-color-danger, #f56c6c); border-color: color-mix(in srgb, var(--el-color-danger, #f56c6c) 45%, transparent); background: color-mix(in srgb, var(--el-color-danger, #f56c6c) 10%, transparent); }',
    '.arpk-alert.success { color: var(--el-color-success, #67c23a); border-color: color-mix(in srgb, var(--el-color-success, #67c23a) 45%, transparent); background: color-mix(in srgb, var(--el-color-success, #67c23a) 10%, transparent); }',
    '.arpk-alert.info { color: var(--el-color-primary, #409eff); border-color: color-mix(in srgb, var(--el-color-primary, #409eff) 45%, transparent); background: color-mix(in srgb, var(--el-color-primary, #409eff) 10%, transparent); }',
    '.arpk-subblock-title { font-size: 13px; font-weight: 600; color: var(--el-text-color-primary, inherit); margin-bottom: 8px; }',
    '.arpk-list { display: flex; flex-direction: column; gap: 8px; }',
    '.arpk-empty { padding: 14px; text-align: center; font-size: 12px; color: var(--el-text-color-secondary, #909399); border: 1px dashed var(--app-border, rgba(128,128,128,.3)); border-radius: 10px; }',
    '.arpk-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 12px; border: 1px solid var(--app-border, rgba(128,128,128,.2)); border-radius: 10px; background: var(--app-surface, rgba(128,128,128,.06)); }',
    '.arpk-row-main { min-width: 0; flex: 1; }',
    '.arpk-row-title { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; font-size: 13px; font-weight: 600; color: var(--el-text-color-primary, inherit); }',
    '.arpk-row-meta { margin-top: 3px; font-size: 12px; color: var(--el-text-color-secondary, #909399); word-break: break-word; }',
    '.arpk-tags { display: inline-flex; flex-wrap: wrap; gap: 5px; }',
    '.arpk-tag { padding: 0 7px; border-radius: 999px; border: 1px solid var(--app-border, rgba(128,128,128,.3)); font-size: 11px; font-weight: 400; color: var(--el-text-color-secondary, #909399); }',
    '.arpk-tag.ok { color: var(--el-color-success, #67c23a); border-color: color-mix(in srgb, var(--el-color-success, #67c23a) 45%, transparent); }',
    '.arpk-row-actions { display: flex; gap: 6px; flex-shrink: 0; }',
    '.arpk-btn { appearance: none; font: inherit; display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 8px 14px; border-radius: 8px; border: 1px solid var(--app-border, rgba(128,128,128,.3)); background: var(--el-fill-color-light, rgba(128,128,128,.12)); color: var(--el-text-color-primary, inherit); font-size: 13px; cursor: pointer; white-space: nowrap; transition: border-color .15s, background-color .15s, opacity .15s; }',
    '.arpk-btn:hover:not(:disabled) { border-color: var(--el-color-primary, #409eff); }',
    '.arpk-btn:disabled { opacity: .55; cursor: not-allowed; }',
    '.arpk-btn-primary { background: var(--el-color-primary, #409eff); border-color: var(--el-color-primary, #409eff); color: #fff; }',
    '.arpk-btn-primary:hover:not(:disabled) { background: var(--el-color-primary-hover, #337ecc); border-color: var(--el-color-primary, #409eff); }',
    '.arpk-btn-small { padding: 4px 10px; font-size: 12px; border-radius: 6px; }',
    '.arpk-btn-danger { color: var(--el-color-danger, #f56c6c); }',
    '.arpk-input { width: 100%; box-sizing: border-box; padding: 8px 10px; border-radius: 8px; border: 1px solid var(--app-border, rgba(128,128,128,.3)); background: var(--el-bg-color, transparent); color: var(--el-text-color-primary, inherit); font: inherit; font-size: 13px; outline: none; }',
    '.arpk-input:focus { border-color: var(--el-color-primary, #409eff); }',
    '.arpk-add-row { display: flex; gap: 8px; margin-top: 10px; }',
    '.arpk-add-row .arpk-input { flex: 1; min-width: 0; }',
    '.arpk-help { margin: 6px 0 0; font-size: 12px; line-height: 1.55; color: var(--el-text-color-secondary, #909399); }',
    '.arpk-help a { color: var(--el-color-primary, #409eff); }',
    '.arpk-settings { padding-top: 14px; border-top: 1px solid var(--app-border, rgba(128,128,128,.2)); }',
    '.arpk-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px 16px; align-items: end; }',
    '.arpk-check { grid-column: 1 / -1; display: inline-flex; align-items: center; gap: 8px; font-size: 13px; color: var(--el-text-color-primary, inherit); cursor: pointer; width: fit-content; }',
    '.arpk-check input { width: 16px; height: 16px; accent-color: var(--el-color-primary, #409eff); }',
    '.arpk-field { display: flex; flex-direction: column; gap: 5px; min-width: 0; }',
    '.arpk-field > label { font-size: 12px; font-weight: 550; color: var(--el-text-color-secondary, #909399); }',
    '.arpk-field .arpk-help { margin-top: 0; }',
    '.arpk-settings-actions { display: flex; align-items: center; flex-wrap: wrap; gap: 10px; margin-top: 12px; }',
    '.arpk-settings-actions .arpk-help { margin-top: 0; }',
    '.arpk-tips { margin-top: 0; padding-top: 12px; border-top: 1px solid var(--app-border, rgba(128,128,128,.2)); }',
    '@media (max-width: 820px) { .arpk-grid { grid-template-columns: 1fr; } .arpk-row { flex-direction: column; align-items: stretch; } .arpk-row-actions { justify-content: flex-end; } .arpk-add-row { flex-direction: column; } }'
  ].join('\n');

  function ensureStyles() {
    if (document.getElementById('arpk-style')) {
      return;
    }
    var style = document.createElement('style');
    style.id = 'arpk-style';
    style.textContent = SECURITY_CSS;
    document.head.appendChild(style);
  }

  function formatTime(ms) {
    if (!ms) {
      return '从未';
    }
    var d = new Date(Number(ms));
    if (isNaN(d.getTime())) {
      return '未知';
    }
    function p(n) {
      return n < 10 ? '0' + n : '' + n;
    }
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes());
  }

  function buildCreatePublicKey(opt) {
    return {
      challenge: b64urlToBuf(opt.challenge),
      rp: {id: opt.rp.id, name: opt.rp.name},
      user: {
        id: b64urlToBuf(opt.user.id),
        name: opt.user.name,
        displayName: opt.user.displayName
      },
      pubKeyCredParams: opt.pubKeyCredParams,
      timeout: opt.timeout,
      attestation: opt.attestation,
      authenticatorSelection: opt.authenticatorSelection,
      excludeCredentials: (opt.excludeCredentials || []).map(function (c) {
        return {type: c.type || 'public-key', id: b64urlToBuf(c.id), transports: c.transports};
      })
    };
  }

  function registerOnce(label) {
    return apiCall('/register/options', 'POST', {name: label}).then(function (opt) {
      return navigator.credentials.create({publicKey: buildCreatePublicKey(opt)}).then(function (cred) {
        if (!cred) {
          throw new Error('未创建通行密钥');
        }
        var r = cred.response;
        return apiCall('/register/verify', 'POST', {
          name: label,
          id: cred.id,
          rawId: bufToB64url(cred.rawId),
          type: cred.type,
          authenticatorAttachment: cred.authenticatorAttachment || undefined,
          response: {
            clientDataJSON: bufToB64url(r.clientDataJSON),
            attestationObject: bufToB64url(r.attestationObject),
            transports: typeof r.getTransports === 'function' ? r.getTransports() : undefined
          }
        });
      });
    });
  }

  function createSecuritySection() {
    var section = document.createElement('section');
    section.id = 'arpk-security-section';
    section.className = 'arpk-block';
    section.innerHTML = ''
      + '<div class="arpk-block-heading">'
      + '  <div>'
      + '    <h4>通行密钥</h4>'
      + '    <p>使用 WebAuthn 通行密钥（Passkey）免密登录，支持 Bitwarden、iCloud 钥匙串、Windows Hello 等</p>'
      + '  </div>'
      + '  <button type="button" class="arpk-btn" data-arpk="refresh">刷新</button>'
      + '</div>'
      + '<div class="arpk-alert" data-arpk="alert" hidden></div>'
      + '<div>'
      + '  <div class="arpk-subblock-title">已注册的通行密钥</div>'
      + '  <div class="arpk-list" data-arpk="list"><div class="arpk-empty">正在加载…</div></div>'
      + '  <div class="arpk-add-row">'
      + '    <input class="arpk-input" data-arpk="new-label" maxlength="48" placeholder="名称，如：我的笔记本 / 手机（可选）" autocomplete="off">'
      + '    <button type="button" class="arpk-btn arpk-btn-primary" data-arpk="add">添加通行密钥</button>'
      + '  </div>'
      + '  <p class="arpk-help" data-arpk="support-hint"></p>'
      + '</div>'
      + '<div class="arpk-settings">'
      + '  <div class="arpk-subblock-title">设置</div>'
      + '  <div class="arpk-grid">'
      + '    <label class="arpk-check"><input type="checkbox" data-arpk="set-enabled"><span>允许使用通行密钥登录</span></label>'
      + '    <div class="arpk-field">'
      + '      <label>依赖方 ID（RP ID，可选）</label>'
      + '      <input class="arpk-input" data-arpk="set-rpid" autocomplete="off">'
      + '      <p class="arpk-help">留空按当前访问域名自动推导，反向代理场景可手动填写</p>'
      + '    </div>'
      + '    <div class="arpk-field">'
      + '      <label>来源 Origin（可选）</label>'
      + '      <input class="arpk-input" data-arpk="set-origin" autocomplete="off">'
      + '      <p class="arpk-help">留空按协议与 Host 自动推导，如 https://ani.example.com</p>'
      + '    </div>'
      + '    <div class="arpk-field">'
      + '      <label>依赖方显示名称</label>'
      + '      <input class="arpk-input" data-arpk="set-rpname" maxlength="64" autocomplete="off" placeholder="ANI-RSS">'
      + '    </div>'
      + '  </div>'
      + '  <div class="arpk-settings-actions">'
      + '    <button type="button" class="arpk-btn arpk-btn-primary" data-arpk="save-settings">保存设置</button>'
      + '    <span class="arpk-help" data-arpk="current-rp"></span>'
      + '  </div>'
      + '</div>'
      + '<p class="arpk-help arpk-tips">浏览器仅在 HTTPS 或 http://localhost 下允许使用通行密钥。使用 Bitwarden 等密码管理器保存通行密钥时，建议先点开并解锁浏览器扩展后再点击「添加通行密钥」；若浏览器返回「Something went wrong.」，通常是扩展未响应，可再点一次重试。独立管理页：<a href="/api/passkey/" target="_blank" rel="noopener">/api/passkey/</a></p>';

    function q(name) {
      return section.querySelector('[data-arpk="' + name + '"]');
    }

    var refreshBtn = q('refresh');
    var alertEl = q('alert');
    var listEl = q('list');
    var labelInput = q('new-label');
    var addBtn = q('add');
    var supportHint = q('support-hint');
    var setEnabled = q('set-enabled');
    var setRpId = q('set-rpid');
    var setOrigin = q('set-origin');
    var setRpName = q('set-rpname');
    var saveSettingsBtn = q('save-settings');
    var currentRp = q('current-rp');

    var supported = isWebAuthnSupported();
    var credentials = [];
    var settings = null;
    var loading = false;
    var alertTimer = null;

    if (supported) {
      supportHint.textContent = '提示：使用 Bitwarden 等第三方密码管理器时，请先点开并解锁浏览器扩展后再点击「添加通行密钥」；若浏览器未弹出扩展或提示 Something went wrong.，可稍后重试一次。';
    } else {
      supportHint.textContent = '当前环境不支持通行密钥：需通过 HTTPS 或 http://localhost 访问，并使用支持 WebAuthn 的现代浏览器。';
      supportHint.style.color = 'var(--el-color-danger, #f56c6c)';
      addBtn.disabled = true;
    }

    function setAlert(message, kind, autoHide) {
      if (alertTimer) {
        clearTimeout(alertTimer);
        alertTimer = null;
      }
      if (!message) {
        alertEl.hidden = true;
        alertEl.textContent = '';
        return;
      }
      alertEl.hidden = false;
      alertEl.textContent = message;
      alertEl.className = 'arpk-alert' + (kind ? ' ' + kind : '');
      if (autoHide !== false) {
        alertTimer = setTimeout(function () {
          alertEl.hidden = true;
        }, kind === 'error' ? 10000 : 4000);
      }
    }

    function renderList() {
      listEl.innerHTML = '';
      if (!credentials.length) {
        var empty = document.createElement('div');
        empty.className = 'arpk-empty';
        empty.textContent = '还没有注册通行密钥，点击下方「添加通行密钥」创建。';
        listEl.appendChild(empty);
        return;
      }
      credentials.forEach(function (c) {
        var row = document.createElement('div');
        row.className = 'arpk-row';

        var main = document.createElement('div');
        main.className = 'arpk-row-main';

        var title = document.createElement('div');
        title.className = 'arpk-row-title';
        var nameSpan = document.createElement('span');
        nameSpan.textContent = c.label || '通行密钥';
        title.appendChild(nameSpan);

        var tags = document.createElement('span');
        tags.className = 'arpk-tags';
        function addTag(text, ok) {
          var tag = document.createElement('span');
          tag.className = 'arpk-tag' + (ok ? ' ok' : '');
          tag.textContent = text;
          tags.appendChild(tag);
        }
        if (c.backupEligible) {
          addTag(c.backupState ? '已同步备份' : '可备份', !!c.backupState);
        } else {
          addTag('仅本设备', false);
        }
        if (c.uvInitialized) {
          addTag('已验证用户', true);
        }
        title.appendChild(tags);
        main.appendChild(title);

        var meta = document.createElement('div');
        meta.className = 'arpk-row-meta';
        var parts = [
          '账号 ' + (c.username || '-'),
          '注册于 ' + formatTime(c.createdAt),
          '最近使用 ' + formatTime(c.lastUsedAt)
        ];
        if (c.transports && c.transports.length) {
          parts.push('传输方式 ' + c.transports.join(' / '));
        }
        meta.textContent = parts.join(' · ');
        main.appendChild(meta);
        row.appendChild(main);

        var actions = document.createElement('div');
        actions.className = 'arpk-row-actions';

        var renameBtn = document.createElement('button');
        renameBtn.type = 'button';
        renameBtn.className = 'arpk-btn arpk-btn-small';
        renameBtn.textContent = '重命名';
        renameBtn.addEventListener('click', function () {
          renameCredential(c);
        });
        actions.appendChild(renameBtn);

        var delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'arpk-btn arpk-btn-small arpk-btn-danger';
        delBtn.textContent = '删除';
        delBtn.addEventListener('click', function () {
          deleteCredential(c);
        });
        actions.appendChild(delBtn);

        row.appendChild(actions);
        listEl.appendChild(row);
      });
    }

    function applySettings(s) {
      settings = s || {};
      setEnabled.checked = !!settings.enabled;
      setRpId.value = settings.rpId || '';
      setOrigin.value = settings.origin || '';
      setRpName.value = settings.rpName || '';
      setRpId.placeholder = '留空自动：' + (settings.currentRpId || '');
      setOrigin.placeholder = '留空自动：' + (settings.currentOrigin || '');
      currentRp.textContent = '当前生效：RP ID ' + (settings.rpId || settings.currentRpId || '-')
        + ' · Origin ' + (settings.origin || settings.currentOrigin || '-');
    }

    function load() {
      if (loading) {
        return Promise.resolve();
      }
      loading = true;
      refreshBtn.disabled = true;
      if (!currentAuthToken()) {
        listEl.innerHTML = '<div class="arpk-empty">登录已失效，请重新登录 ANI-RSS 后刷新页面。</div>';
        loading = false;
        refreshBtn.disabled = false;
        return Promise.resolve();
      }
      return Promise.all([apiCall('/credentials', 'GET'), apiCall('/settings', 'GET')])
        .then(function (res) {
          credentials = res[0] || [];
          renderList();
          applySettings(res[1] || {});
        })
        .catch(function (err) {
          if (err && err.code === 403) {
            listEl.innerHTML = '<div class="arpk-empty">登录已失效，请重新登录 ANI-RSS 后刷新页面。</div>';
            setAlert('登录已失效，请重新登录 ANI-RSS', 'error');
          } else {
            setAlert((err && err.message) || String(err), 'error');
          }
        })
        .then(function () {
          loading = false;
          refreshBtn.disabled = false;
        });
    }

    function setAddBusy(busy, text) {
      addBtn.disabled = busy || !supported;
      addBtn.textContent = text || '添加通行密钥';
    }

    function addCredential() {
      if (!supported || addBtn.disabled) {
        return;
      }
      var label = labelInput.value.trim();
      setAlert('');
      setAddBusy(true, '等待验证...');
      var attempt = 0;

      function run() {
        attempt++;
        return registerOnce(label).catch(function (err) {
          if (attempt === 1 && isTransientCredentialError(err)) {
            setAlert('浏览器或密码管理器扩展未响应，正在自动重试一次…', 'info', false);
            return sleep(500).then(run);
          }
          throw err;
        });
      }

      run()
        .then(function (cred) {
          labelInput.value = '';
          setAlert('通行密钥添加成功' + (cred && cred.label ? '：' + cred.label : '') + '，退出登录后可在登录页使用', 'success');
          return load();
        })
        .catch(function (err) {
          if (err && err.code === 403) {
            setAlert('登录已失效，请重新登录 ANI-RSS 后刷新页面', 'error');
          } else if (isTransientCredentialError(err)) {
            setAlert('浏览器返回「Something went wrong.」：通常是 Bitwarden 等密码管理器扩展未弹出或未解锁。请点开扩展图标解锁后，再点击「添加通行密钥」重试', 'error');
          } else if (isPendingRequestError(err)) {
            setAlert('上一次通行密钥请求仍在等待浏览器响应，请先取消浏览器/扩展弹窗，稍候再试', 'error');
          } else if (err && err.name === 'InvalidStateError') {
            setAlert('该设备上已注册过通行密钥，请先删除旧凭据或更换设备后重试', 'error');
          } else if (err && err.name === 'NotAllowedError') {
            setAlert('已取消创建，或当前没有可用的通行密钥提供程序；使用 Bitwarden 时请先点开并解锁扩展后重试', 'error');
          } else {
            setAlert((err && err.message) || String(err), 'error');
          }
        })
        .then(function () {
          setAddBusy(false);
        });
    }

    function renameCredential(cred) {
      var next = window.prompt('输入新的通行密钥名称（最多 48 个字符）', cred.label || '');
      if (next === null) {
        return;
      }
      next = next.trim();
      if (!next) {
        setAlert('名称不能为空', 'error');
        return;
      }
      apiCall('/credentials/rename', 'POST', {id: cred.id, label: next})
        .then(function () {
          setAlert('已重命名', 'success');
          return load();
        })
        .catch(function (err) {
          if (err && err.code === 403) {
            setAlert('登录已失效，请重新登录 ANI-RSS', 'error');
          } else {
            setAlert((err && err.message) || String(err), 'error');
          }
        });
    }

    function deleteCredential(cred) {
      if (!window.confirm('确定删除通行密钥「' + (cred.label || '') + '」吗？删除后该设备将无法再用它登录。')) {
        return;
      }
      apiCall('/credentials/delete', 'POST', {id: cred.id})
        .then(function () {
          setAlert('已删除通行密钥', 'success');
          return load();
        })
        .catch(function (err) {
          if (err && err.code === 403) {
            setAlert('登录已失效，请重新登录 ANI-RSS', 'error');
          } else {
            setAlert((err && err.message) || String(err), 'error');
          }
        });
    }

    function saveSettings() {
      saveSettingsBtn.disabled = true;
      setAlert('');
      apiCall('/settings', 'POST', {
        enabled: setEnabled.checked,
        rpId: setRpId.value.trim(),
        origin: setOrigin.value.trim(),
        rpName: setRpName.value.trim()
      })
        .then(function (data) {
          applySettings(data);
          setAlert('设置已保存', 'success');
        })
        .catch(function (err) {
          if (err && err.code === 403) {
            setAlert('登录已失效，请重新登录 ANI-RSS', 'error');
          } else {
            setAlert((err && err.message) || String(err), 'error');
          }
        })
        .then(function () {
          saveSettingsBtn.disabled = false;
        });
    }

    refreshBtn.addEventListener('click', function () {
      load();
    });
    addBtn.addEventListener('click', addCredential);
    saveSettingsBtn.addEventListener('click', saveSettings);
    labelInput.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        addCredential();
      }
    });

    return {
      el: section,
      load: load
    };
  }

  var SECURITY_MARKERS = ['登录有效时间', '禁止多端登录', '仅允许内网 IP 访问', '校验登录 IP',
    '限制尝试次数', '启用 IP 白名单', '新密码'];
  var lastGenericSecurityCheck = 0;

  function isVisibleEl(el) {
    return !!(el && el.getClientRects && el.getClientRects().length > 0);
  }

  function normalizedText(el) {
    return ((el && el.textContent) || '').replace(/\s+/g, ' ').trim();
  }

  function findExactTextEl(text) {
    var nodes = document.querySelectorAll('div, span, label, h1, h2, h3, h4, h5, h6, p, legend');
    var best = null;
    for (var i = 0; i < nodes.length; i++) {
      var el = nodes[i];
      if (!isVisibleEl(el) || (el.closest && el.closest('#arpk-security-section'))) {
        continue;
      }
      if (normalizedText(el) === text) {
        // 取最深的匹配元素，避免命中外层容器
        if (!best || best.contains(el)) {
          best = el;
        }
      }
    }
    return best;
  }

  function markerCountIn(el) {
    if (!el) {
      return 0;
    }
    var text = el.textContent || '';
    var count = 0;
    for (var i = 0; i < SECURITY_MARKERS.length; i++) {
      if (text.indexOf(SECURITY_MARKERS[i]) >= 0) {
        count++;
      }
    }
    return count;
  }

  /**
   * 第三方 WebUI 通用兜底：已登录且页面同时出现多个安全设置标志文案时，
   * 认定为安全设置页，找「会话」标题（或登录有效时间所在区块）作为插入锚点。
   */
  function findGenericSecurityAnchor() {
    if (!currentAuthToken()) {
      return null;
    }
    var now = Date.now();
    if (now - lastGenericSecurityCheck < 800) {
      return null;
    }
    lastGenericSecurityCheck = now;
    var present = 0;
    var hasCore = false;
    for (var i = 0; i < SECURITY_MARKERS.length; i++) {
      if (findExactTextEl(SECURITY_MARKERS[i])) {
        present++;
        if (SECURITY_MARKERS[i] === '登录有效时间' || SECURITY_MARKERS[i] === '禁止多端登录') {
          hasCore = true;
        }
      }
    }
    if (!hasCore || present < 3) {
      return null;
    }
    var anchor = findExactTextEl('会话') || findExactTextEl('访问控制')
      || findExactTextEl('登录有效时间');
    if (!anchor) {
      return null;
    }
    // 向上找一个「父容器含多个安全标志、自身只是其中一个区块」的层级，
    // 把管理区插在这个区块之前（如 Material 主题的「会话」标题之前）。
    var block = anchor;
    for (var depth = 0; depth < 6; depth++) {
      var parent = block.parentElement;
      if (!parent || parent === document.body) {
        break;
      }
      if (markerCountIn(parent) >= 3 && markerCountIn(block) < markerCountIn(parent)
          && parent.children.length >= 2) {
        return block;
      }
      block = parent;
    }
    return anchor;
  }

  function syncSecuritySection() {
    if (!document.body) {
      return;
    }
    if (document.getElementById('arpk-security-section')) {
      return;
    }
    var page = document.querySelector('.config-content .security-page') || document.querySelector('.security-page');
    if (page) {
      ensureStyles();
      security = createSecuritySection();
      var firstBlock = page.querySelector('.security-block');
      if (firstBlock && firstBlock.parentNode) {
        firstBlock.insertAdjacentElement('afterend', security.el);
      } else {
        page.appendChild(security.el);
      }
      security.load();
      return;
    }
    // 第三方主题：官方 .security-page 不存在时走通用锚点
    var anchor = findGenericSecurityAnchor();
    if (!anchor || !anchor.parentNode) {
      return;
    }
    ensureStyles();
    security = createSecuritySection();
    security.el.style.margin = '16px 0 8px';
    anchor.parentNode.insertBefore(security.el, anchor);
    security.load();
  }

  /* ============================ 扫描与注入 ============================ */

  var scheduled = false;
  function scan() {
    if (scheduled) {
      return;
    }
    scheduled = true;
    (window.requestAnimationFrame || function (fn) {
      setTimeout(fn, 16);
    })(function () {
      scheduled = false;
      try {
        injectLoginButton();
        syncSecuritySection();
      } catch (e) {
        // 忽略注入异常，避免影响主界面
      }
    });
  }

  function start() {
    var target = document.body || document.documentElement;
    if (target && window.MutationObserver) {
      new MutationObserver(scan).observe(target, {childList: true, subtree: true});
    }
    window.addEventListener('hashchange', scan);
    window.addEventListener('focus', function () {
      statusAt = 0;
      scan();
    });
    // 兜底轮询，覆盖路由切换与 Vue 异步渲染
    setInterval(scan, 1200);
    scan();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start, {once: true});
  } else {
    start();
  }
})();
