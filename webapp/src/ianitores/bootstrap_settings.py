"""Migration/credential bootstrap only; never used by Apache or controller."""
from .base_settings import *

SECRET_KEY = 'bootstrap-settings-do-not-serve-http'
