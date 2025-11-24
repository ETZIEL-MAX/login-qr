"""Esquemas Pydantic (v2) para validar/serializar entradas/salidas.

- UserCreate/UserRead: creación y lectura de usuarios
- RoleBase/RoleRead: creación y lectura de roles
- LinkCreate/LinkRead/LinkData: creación, lectura y guardado de links
- Token, TokenData: autenticación JWT
"""
from pydantic import BaseModel, ConfigDict
from typing import Optional, List, Dict


class RoleBase(BaseModel):
    name: str


class RoleRead(RoleBase):
    id: int
    model_config = ConfigDict(from_attributes=True)


class UserBase(BaseModel):
    username: str
    email: str


class UserCreate(UserBase):
    password: str
    role: str


class UserRead(UserBase):
    id: int
    is_active: bool
    roles: List[RoleRead] = []
    model_config = ConfigDict(from_attributes=True)


class Token(BaseModel):
    access_token: str
    token_type: str


class TokenData(BaseModel):
    username: Optional[str] = None


class LinkCreate(BaseModel):
    title: str
    link_de: str
    fields: List[str] = ["campo1", "campo2", "campo3"]


class LinkRead(BaseModel):
    id: int
    title: str
    link_de: str
    fields: List[str]
    data: Dict[str, Optional[str]] = {}


class LinkData(BaseModel):
    data: Dict[str, Optional[str]]


class RoleAssign(BaseModel):
    role: str

