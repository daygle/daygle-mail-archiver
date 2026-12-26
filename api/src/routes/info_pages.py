"""Static information pages available to every logged-in user."""
from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from ..utils.templates import templates
from ..utils.web import require_login

router = APIRouter()


def _render(request: Request, template: str):
    if not require_login(request):
        return RedirectResponse("/login", status_code=303)
    return templates.TemplateResponse(template, {"request": request})


@router.get("/about")
def about_page(request: Request):
    return _render(request, "about.html")


@router.get("/help")
def help_page(request: Request):
    return _render(request, "help.html")


@router.get("/donate")
def donate_page(request: Request):
    return _render(request, "donate.html")
