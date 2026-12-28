use super::{
    Answer, BAD_FORM, Form, Problem, Value, database, field, internal, json, json_response,
    sessions, settings, text,
};

pub(super) fn session(owner: Option<i64>) -> Answer {
    let name = if let Some(id) = owner {
        let found = database::query(
            "SELECT name FROM accounts WHERE id = ?1",
            &[Value::Integer(id)],
        )?;
        let Some([Value::Text(name)]) = found.rows.first().map(Vec::as_slice) else {
            return Err(internal().into());
        };
        Some(name.clone())
    } else {
        None
    };
    Ok(json_response(
        200,
        &json!({
            "account": name,
            "token": sessions::form_token()?,
            "registration": settings::get("open_registration")? == "true",
        }),
    ))
}

pub(super) fn enter(form: &Form, register: bool) -> Answer {
    if !sessions::allow("sign-in", 10, 900)? {
        return Err(Problem(429, "Too many attempts. Try again in 15 minutes."));
    }
    if !form.files.is_empty() {
        return Err(BAD_FORM);
    }
    let name = field(&form.fields, "name")?.trim();
    let password = field(&form.fields, "password")?;
    if !(1..=24).contains(&name.len())
        || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return Err(Problem(
            422,
            "Use 1–24 letters (A–Z), digits or underscores for your name.",
        ));
    }
    if password.chars().count() < 10 || password.len() > 1024 {
        return Err(Problem(
            422,
            "Use at least 10 characters and at most 1,024 bytes for your password.",
        ));
    }
    let id = if register {
        create(name, password)?
    } else {
        authenticate(name, password)?
    };
    sessions::create(&id.to_string())?;
    Ok(json_response(200, &json!({})))
}

fn create(name: &str, password: &str) -> Result<i64, Problem> {
    if settings::get("open_registration")? != "true" {
        return Err(Problem(
            403,
            "Registration is closed. Sign in with an existing account.",
        ));
    }
    let hash = sessions::hash_password(password)?;
    let tx = database::begin()?;
    let made = tx.query(
        "INSERT INTO accounts (name, password_hash) VALUES (?1, ?2) \
         ON CONFLICT(name) DO NOTHING RETURNING id",
        &[text(name), Value::Text(hash)],
    )?;
    let Some([Value::Integer(id)]) = made.rows.first().map(Vec::as_slice) else {
        return Err(Problem(
            409,
            "That name is taken. Choose another name or sign in.",
        ));
    };
    tx.commit()?;
    Ok(*id)
}

fn authenticate(name: &str, password: &str) -> Result<i64, Problem> {
    let found = database::query(
        "SELECT id, password_hash FROM accounts WHERE name = ?1",
        &[text(name)],
    )?;
    if let Some([Value::Integer(id), Value::Text(hash)]) = found.rows.first().map(Vec::as_slice) {
        if sessions::verify_password(password, hash)? {
            return Ok(*id);
        }
    } else {
        // Do similar work for an unknown name and a wrong password.
        sessions::hash_password(password)?;
    }
    Err(Problem(401, "Check your name and password and try again."))
}
