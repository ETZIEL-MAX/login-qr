from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm


# ORM / Base de datos
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base


# Seguridad
from passlib.context import CryptContext
from jose import JWTError, jwt


# Utilidades
from datetime import datetime, timedelta
import qrcode
import os


def placeholder():
    # Archivo inicial, será expandido con modelos, conexión y rutas.
    return "Backend base cargado."