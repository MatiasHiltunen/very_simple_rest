function translate(source, values) {
  const message = Object.hasOwn(messages, source) ? messages[source] : source;
  if (!values) return message;
  return message.replace(/\{(\w+)\}/g, (original, key) =>
    Object.hasOwn(values, key) ? values[key] : original
  );
}

const pageLocale = pageLanguage === 'fi' ? 'fi-FI' : 'en-GB';
const numberFormat = new Intl.NumberFormat(pageLocale);
const pluralRules = new Intl.PluralRules(pageLocale);
const dateFormat = new Intl.DateTimeFormat(pageLocale, {
  dateStyle: 'medium',
  timeStyle: 'short',
  timeZone: 'UTC',
});

function accountDate(value, fallback = '-') {
  if (!value) return fallback;
  if (pageLanguage === 'en') return value;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : dateFormat.format(date) + ' UTC';
}

function accountRole(role) {
  if (pageLanguage === 'en') return role;
  if (role === 'admin') return translate('Administrator');
  if (role === 'user') return translate('User');
  return role;
}

async function responseMessage(response, fallback = 'Request failed') {
  const text = await response.text();
  let payload = {};
  try {
    payload = JSON.parse(text) || {};
  } catch {
    if (pageLanguage === 'en') return text || fallback;
  }
  if (pageLanguage === 'en') return payload.message || payload.code || fallback;
  const errorMessages = {
    auth_email_unavailable: 'Email delivery is unavailable. Try again later.',
    authorization_required: 'Sign in to continue.',
    duplicate_email: 'An account already uses this email address.',
    expired_token: 'The link has expired. Request a new one.',
    forbidden: 'Your account does not have permission for this action.',
    invalid_credentials: 'Check the password and try again.',
    invalid_csrf: 'Refresh the page and try again.',
    invalid_token: 'The link is invalid. Request a new one.',
    rate_limited: 'Too many attempts. Try again later.',
    unauthorized: 'Sign in to continue.',
  };
  if (payload.message === 'Current password is incorrect') {
    return translate('Current password is incorrect');
  }
  if (Object.hasOwn(errorMessages, payload.code)) return translate(errorMessages[payload.code]);
  if (response.status === 401) return translate('Sign in to continue.');
  if (response.status === 429) return translate('Too many attempts. Try again later.');
  return translate(fallback);
}
