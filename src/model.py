from pydantic import BaseModel
from typing import Optional, List
import datetime


class Hello (BaseModel):
    greeting: str

