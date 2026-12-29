# FastAuth

<p align="center">
  <img src="https://raw.githubusercontent.com/AstralMortem/fastauth/master/logo.png?sanitize=true" alt="FastAuth">
</p>

**FastAuth** adds login, accounts and access control to [FastAPI](https://fastapi.tiangolo.com/). Start with a password login in a few lines and turn on more features when you need them.

- **Login**: password, OAuth (any `httpx-oauth` client), magic link, or your own provider
- **Tokens**: JWT, Redis or database, in a header or in cookies
- **Accounts**: signup, email verification, password reset, `/me`
- **Sessions**: real logout, log out everywhere, stolen refresh token detection
- **Two-factor login** with authenticator apps
- **RBAC**: roles and permissions
- **Hooks** for your own code on every event

```python
async def get_auth_service(db: SessionDep):
    return AuthService(settings, UserRepository(db))

security = FastAuth(settings, get_auth_service, BearerTransport())

app.include_router(get_auth_router(security))

@app.get("/me")
async def me(user: User = security.current_user()):
    return user.email
```

Next: [install it](guide/installation.md) and follow the [quick start](guide/quickstart.md). Coming from v1? Read the [migration guide](guide/migration.md).
