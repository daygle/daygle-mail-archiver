import logging
from functools import lru_cache
from pathlib import Path
from babel.support import Translations


def request_gettext(request):
    """Return a gettext function for the language in the request session.

    Route code calls this once per request and uses the result (conventionally
    named ``_``) to wrap user-visible strings such as flash messages, so babel
    can extract them and the running locale can translate them.
    """
    lang = 'en'
    if request is not None and "session" in getattr(request, "scope", {}):
        lang = request.session.get('language', 'en')
    return get_gettext(lang)


@lru_cache(maxsize=32)
def _load_gettext(lang, cwd):
    """Load and cache the gettext function for `lang` (keyed by cwd)."""
    # Try several likely locations for the `locales` directory so this works
    # both on the developer machine and inside the Docker container.
    candidates = []
    p = Path(__file__).resolve()
    # neighbors: /app/utils -> /app/locales
    candidates.append(p.parents[1] / 'locales')
    # repo-style: api/src/utils -> api/locales
    candidates.append(p.parents[2] / 'locales')
    # project root cwd/locales
    candidates.append(Path(cwd) / 'locales')
    # fallback absolute /app/locales (Dockerfile copies to /app/locales)
    candidates.append(Path('/app/locales'))

    chosen = None
    for c in candidates:
        try:
            if c.exists() and any(c.iterdir()):
                chosen = str(c)
                break
        except Exception:
            continue

    if chosen:
        try:
            trans = Translations.load(chosen, [lang], domain='messages')
            try:
                mo_path = Path(chosen) / lang / 'LC_MESSAGES' / 'messages.mo'
                logging.debug(f"i18n: loaded translations from {chosen} for {lang} (mo_path={mo_path})")
            except Exception:
                pass
            # Return the gettext function from loaded translations
            return trans.gettext
        except Exception as e:
            logging.warning(f"i18n: failed to load translations from {chosen} for {lang}: {e}")
    else:
        logging.warning(f"i18n: no locales directory found among candidates: {candidates}")

    # If we reach here (either no chosen path or .mo loading failed),
    # fall back to returning the msgid as-is (identity function)
    logging.info(f"i18n: using identity function (no translation) for language: {lang}")
    return lambda x: x


def get_gettext(lang='en'):
    """Return a gettext function for `lang`.

    Loads compiled `.mo` files from the project's `api/locales` directory.
    Falls back to a small hardcoded dictionary if loading fails. Results are
    cached per language so requests do not re-read `.mo` files from disk.
    """
    return _load_gettext(lang, str(Path.cwd()))
