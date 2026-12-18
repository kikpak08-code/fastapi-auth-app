import os
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy import String, select
from passlib.context import CryptContext

DATABASE_URL = os.getenv("DATABASE_URL")
engine = create_async_engine(DATABASE_URL)
SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
templates = Jinja2Templates(directory="templates")


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(200))


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield


app = FastAPI(lifespan=lifespan)


async def get_db():
    async with SessionLocal() as session:
        yield session


def validate_credentials(username: str, password: str):
    errors = []
    if not username or not username.strip():
        errors.append("用户名不能为空")
    elif len(username.strip()) < 3:
        errors.append("用户名至少 3 个字符")
    if not password or not password.strip():
        errors.append("密码不能为空")
    elif len(password) < 6:
        errors.append("密码至少 6 位")
    return errors


@app.post("/register")
async def register(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    username = username.strip()
    errors = validate_credentials(username, password)
    if not errors:
        existing = await db.execute(select(User).where(User.username == username))
        if existing.scalar_one_or_none():
            errors.append("该用户名已被注册")
    if errors:
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "errors": errors, "mode": "register", "username": username},
            status_code=400,
        )
    db.add(User(username=username, password_hash=pwd_context.hash(password)))
    await db.commit()
    return RedirectResponse("/login?registered=1", status_code=303)


@app.post("/login")
async def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: AsyncSession = Depends(get_db),
):
    username = username.strip()
    errors = validate_credentials(username, password)
    if not errors:
        result = await db.execute(select(User).where(User.username == username))
        user = result.scalar_one_or_none()
        if not user or not pwd_context.verify(password, user.password_hash):
            errors.append("用户名或密码错误")
    if errors:
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "errors": errors, "mode": "login", "username": username},
            status_code=400,
        )
    return RedirectResponse(f"/dashboard?user={username}", status_code=303)


@app.get("/", response_class=HTMLResponse)
async def index():
    return RedirectResponse("/login", status_code=303)


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, registered: int = 0):
    return templates.TemplateResponse(
        "login.html",
        {"request": request, "errors": [], "mode": "login", "registered": registered},
    )


@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    return templates.TemplateResponse(
        "login.html",
        {"request": request, "errors": [], "mode": "register"},
    )


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request, user: str = ""):
    if not user:
        return RedirectResponse("/login", status_code=303)
    return templates.TemplateResponse("dashboard.html", {"request": request, "user": user})


@app.get("/api/me")
async def api_me(user: str = ""):
    if not user:
        raise HTTPException(status_code=401, detail="未登录")
    return {"user": user, "message": "这是受保护的 API 数据"}


@app.get("/api/health")
async def api_health():
    return {"status": "ok"}
