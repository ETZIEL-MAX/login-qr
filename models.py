"""Modelos ORM (SQLAlchemy) para usuarios, roles y links.

- user_roles: tabla puente muchos-a-muchos entre usuarios y roles
- Role: rol de acceso (admin, editor, lector)
- User: usuario del sistema con roles asignados
- Link: cuestionario (campos definidos y datos guardados)
"""
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Table, ForeignKey, Text
from sqlalchemy.orm import relationship
from datetime import datetime
from database import Base


user_roles = Table(
    "user_roles",
    Base.metadata,
    Column("user_id", Integer, ForeignKey("users.id"), primary_key=True),
    Column("role_id", Integer, ForeignKey("roles.id"), primary_key=True),
)


class Role(Base):
    """Rol de acceso del sistema."""
    __tablename__ = "roles"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(50), unique=True, nullable=False)

    def __repr__(self):
        return f"<Role {self.name}>"


class User(Base):
    """Usuario con credenciales y relación de roles."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, nullable=False, index=True)
    email = Column(String(100), unique=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    roles = relationship("Role", secondary=user_roles, backref="users", lazy="selectin")

    def __repr__(self):
        return f"<User {self.username}>"


class Link(Base):
    """Link/cuestionario creado por un usuario.

    - title: título visible del cuestionario
    - link_de: identificador asociado (solo minúsculas)
    - fields_json: lista de campos (JSON)
    - data_json: datos capturados (JSON)
    - created_by: referencia al usuario creador
    """
    __tablename__ = "links"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(200), nullable=False)
    link_de = Column(String(100), nullable=False, index=True)
    fields_json = Column(Text, nullable=False)
    data_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    created_by_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_by = relationship("User")