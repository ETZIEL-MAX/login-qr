"""
Aplicación FastAPI para Registro QR

Responsabilidades principales:
- Autenticación JWT y gestión de usuarios y roles
- Creación y edición de links (cuestionarios) con control de permisos
- Generación de QR en backend apuntando al cuestionario
- Servir frontend estático
"""
from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, Response
import os
import json
import io
import urllib.parse
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from sqlalchemy import or_

from database import init_db, get_db, engine
from sqlalchemy import text
from models import User, Role, Link
from schemas import UserCreate, UserRead, RoleRead, RoleBase, Token, LinkCreate, LinkRead, LinkData, RoleAssign
from auths import hash_password, authenticate_user, create_access_token, get_current_user

app = FastAPI(title="Registro QR API")
FRONTEND_DIR = os.path.join(os.path.dirname(__file__), "frontend")


@app.on_event("startup")
def on_startup():
    """Inicializa BD, siembra roles/usuario admin y aplica migración ligera.

    - Crea roles por defecto: admin, editor, lector
    - Asegura usuario admin/admin con rol admin
    - Añade columna `link_de` si la tabla `links` ya existía sin ella
    """
    init_db()
    # seed admin role and user
    from sqlalchemy.orm import Session
    db: Session = next(get_db())
    try:
        editor_role = db.query(Role).filter(Role.name == "editor").first()
        if not editor_role:
            editor_role = Role(name="editor")
            db.add(editor_role)
            db.commit()
            db.refresh(editor_role)
        lector_role = db.query(Role).filter(Role.name == "lector").first()
        if not lector_role:
            lector_role = Role(name="lector")
            db.add(lector_role)
            db.commit()
            db.refresh(lector_role)
        admin_role = db.query(Role).filter(Role.name == "admin").first()
        if not admin_role:
            admin_role = Role(name="admin")
            db.add(admin_role)
            db.commit()
            db.refresh(admin_role)
        admin_user = db.query(User).filter(User.username == "admin").first()
        if not admin_user:
            admin_user = User(
                username="admin",
                email="admin@example.com",
                hashed_password=hash_password("admin"),
            )
            db.add(admin_user)
            db.commit()
            db.refresh(admin_user)
        if admin_role not in admin_user.roles:
            admin_user.roles.append(admin_role)
            db.commit()
    finally:
        db.close()

    try:
        with engine.connect() as conn:
            cols = conn.execute(text("PRAGMA table_info(links)")).fetchall()
            names = {c[1] for c in cols}
            if "link_de" not in names:
                conn.execute(text("ALTER TABLE links ADD COLUMN link_de VARCHAR(100)"))
    except Exception:
        pass


@app.get("/health")
def health():
    """Endpoint simple de salud."""
    return {"status": "ok"}


@app.post("/users", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def create_user(payload: UserCreate, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Crea usuario (solo admin) y asigna rol indicado (admin/editor/lector)."""
    # require admin role
    if not any(r.name == "admin" for r in current_user.roles):
        raise HTTPException(status_code=403, detail="Requiere rol admin")
    try:
        exists = db.query(User).filter(or_(User.username == payload.username, User.email == payload.email)).first()
        if exists:
            raise HTTPException(status_code=400, detail="Usuario o email ya registrado")
        user = User(
            username=payload.username,
            email=payload.email,
            hashed_password=hash_password(payload.password),
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        role_name = (payload.role or "lector").lower()
        if role_name not in ("admin", "editor", "lector"):
            raise HTTPException(status_code=400, detail="Rol inválido")
        role = db.query(Role).filter(Role.name == role_name).first()
        if not role:
            role = Role(name=role_name)
            db.add(role)
            db.commit()
            db.refresh(role)
        user.roles.append(role)
        db.commit()
        db.refresh(user)
        return user
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/users/me", response_model=UserRead)
def read_me(current_user: User = Depends(get_current_user)):
    """Devuelve el usuario autenticado actual."""
    return current_user


@app.get("/roles", response_model=list[RoleRead])
def list_roles(db: Session = Depends(get_db)):
    """Lista roles existentes."""
    return db.query(Role).all()


@app.post("/roles", response_model=RoleRead, status_code=status.HTTP_201_CREATED)
def create_role(payload: RoleBase, db: Session = Depends(get_db)):
    """Crea un rol por nombre si no existe."""
    exists = db.query(Role).filter(Role.name == payload.name).first()
    if exists:
        raise HTTPException(status_code=400, detail="Rol ya existe")
    role = Role(name=payload.name)
    db.add(role)
    db.commit()
    db.refresh(role)
    return role


@app.post("/token", response_model=Token)
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    """Autentica y genera JWT con `sub` = username."""
    user = authenticate_user(db, form_data.username, form_data.password)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Usuario o contraseña incorrectos")
    access_token = create_access_token({"sub": user.username})
    return {"access_token": access_token, "token_type": "bearer"}


@app.post("/users/{user_id}/roles/{role_id}", response_model=UserRead)
def assign_role(user_id: int, role_id: int, db: Session = Depends(get_db)):
    """Asigna un rol existente a un usuario (uso interno/demos)."""
    user = db.query(User).get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    role = db.query(Role).get(role_id)
    if not role:
        raise HTTPException(status_code=404, detail="Rol no encontrado")
    if role not in user.roles:
        user.roles.append(role)
        db.commit()
        db.refresh(user)
    return user


@app.delete("/users/{user_id}/roles/{role_id}", response_model=UserRead)
def remove_role(user_id: int, role_id: int, db: Session = Depends(get_db)):
    """Elimina un rol del usuario (uso interno/demos)."""
    user = db.query(User).get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    role = db.query(Role).get(role_id)
    if not role:
        raise HTTPException(status_code=404, detail="Rol no encontrado")
    if role in user.roles:
        user.roles.remove(role)
        db.commit()
        db.refresh(user)
    return user


@app.post("/links", response_model=LinkRead, status_code=status.HTTP_201_CREATED)
def create_link(payload: LinkCreate, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Crea link de cuestionario (solo editor/admin). Valida `link_de` minúsculas."""
    if not any(r.name in ("editor", "admin") for r in current_user.roles):
        raise HTTPException(status_code=403, detail="Requiere rol editor o admin")
    if payload.link_de != payload.link_de.lower():
        raise HTTPException(status_code=400, detail="'link_de' debe estar en minúsculas")
    fields_json = json.dumps(payload.fields)
    link = Link(title=payload.title, link_de=payload.link_de, fields_json=fields_json, data_json=json.dumps({}), created_by_id=current_user.id)
    db.add(link)
    db.commit()
    db.refresh(link)
    return {"id": link.id, "title": link.title, "link_de": link.link_de, "fields": payload.fields, "data": {}}


@app.get("/links/{link_id}", response_model=LinkRead)
def get_link(link_id: int, db: Session = Depends(get_db)):
    """Obtiene un link y su contenido."""
    link = db.query(Link).get(link_id)
    if not link:
        raise HTTPException(status_code=404, detail="Link no encontrado")
    fields = json.loads(link.fields_json) if link.fields_json else []
    data = json.loads(link.data_json) if link.data_json else {}
    return {"id": link.id, "title": link.title, "link_de": (link.link_de or ""), "fields": fields, "data": data}


@app.post("/links/{link_id}/fill", response_model=LinkRead)
def fill_link(link_id: int, payload: LinkData, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Guarda datos del cuestionario (solo editor/admin)."""
    if not any(r.name in ("editor", "admin") for r in current_user.roles):
        raise HTTPException(status_code=403, detail="Requiere rol editor o admin")
    link = db.query(Link).get(link_id)
    if not link:
        raise HTTPException(status_code=404, detail="Link no encontrado")
    link.data_json = json.dumps(payload.data)
    db.commit()
    fields = json.loads(link.fields_json) if link.fields_json else []
    data = json.loads(link.data_json) if link.data_json else {}
    return {"id": link.id, "title": link.title, "link_de": link.link_de, "fields": fields, "data": data}


@app.get("/links/{link_id}/qr.png")
def link_qr(link_id: int, request: Request, db: Session = Depends(get_db)):
    """Genera un PNG de QR apuntando al cuestionario del `link_id`."""
    link = db.query(Link).get(link_id)
    if not link:
        raise HTTPException(status_code=404, detail="Link no encontrado")
    base = str(request.base_url).rstrip("/")
    content_url = f"{base}/frontend/questionnaire.html?id={link.id}&de={urllib.parse.quote(link.link_de or '')}"
    try:
        import qrcode
        img = qrcode.make(content_url)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        buf.seek(0)
        return Response(content=buf.getvalue(), media_type="image/png")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


if __name__ == "__main__":
    # Arranque simple para verificar creación de tablas
    init_db()
    print("Base de datos inicializada")
app.mount("/frontend", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")

@app.get("/")
def root():
    """Sirve la página índice del frontend."""
    return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))
@app.get("/users", response_model=list[UserRead])
def list_users(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Lista usuarios (solo admin)."""
    if not any(r.name == "admin" for r in current_user.roles):
        raise HTTPException(status_code=403, detail="Requiere rol admin")
    return db.query(User).all()


@app.delete("/users/{user_id}")
def delete_user(user_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Elimina usuario (solo admin)."""
    if not any(r.name == "admin" for r in current_user.roles):
        raise HTTPException(status_code=403, detail="Requiere rol admin")
    user = db.query(User).get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    db.delete(user)
    db.commit()
    return {"deleted": True}


@app.put("/users/{user_id}/role", response_model=UserRead)
def update_user_role(user_id: int, payload: RoleAssign, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Reemplaza roles del usuario por el rol indicado (solo admin)."""
    if not any(r.name == "admin" for r in current_user.roles):
        raise HTTPException(status_code=403, detail="Requiere rol admin")
    user = db.query(User).get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    role_name = (payload.role or "lector").lower()
    if role_name not in ("admin", "editor", "lector"):
        raise HTTPException(status_code=400, detail="Rol inválido")
    role = db.query(Role).filter(Role.name == role_name).first()
    if not role:
        role = Role(name=role_name)
        db.add(role)
        db.commit()
        db.refresh(role)
    # Reemplazar roles actuales por el nuevo
    user.roles = [role]
    db.commit()
    db.refresh(user)
    return user