"""A fixture: a valid program that imports a package nobody installed."""
import not_installed_anywhere

print(not_installed_anywhere.verify("token"))
