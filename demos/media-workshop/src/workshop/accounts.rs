use super::{
    Answer, Error, Form, Problem, Value, database, field, json, json_response, number, sessions,
    settings, text,
};

fn current() -> Result<Option<i64>, Error> {
    Ok(sessions::current()?.as_deref().and_then(number))
}

pub(super) fn owner() -> Result<i64, Problem> {
    current()?.ok_or(Problem::Request(401, "Sign in to see your conversions."))
}

pub(super) fn session(route: &str) -> Answer {
    let account = if let Some(id) = current()? {
        let found = database::query(
            "SELECT name FROM accounts WHERE id = ?1",
            &[Value::Integer(id)],
        )?;
        match found.rows.first().map(Vec::as_slice) {
            Some([Value::Text(name)]) => Some(name.clone()),
            _ => return Err(super::internal().into()),
        }
    } else {
        None
    };
    Ok(json_response(
        200,
        &json!({
            "account": account,
            "token": sessions::form_token()?,
            "registration": settings::get("open_registration")? == "true",
            "image": route != "video-session",
            "video": route != "image-session",
        }),
    ))
}

pub(super) fn enter(form: &Form, register: bool) -> Answer {
    if !sessions::allow("sign-in", 10, 900)? {
        return Err(Problem::Request(
            429,
            "Too many attempts. Please try again later.",
        ));
    }
    let name = field(&form.fields, "name")?.trim();
    let password = field(&form.fields, "password")?;
    if !form.files.is_empty()
        || name.is_empty()
        || name.chars().count() > 40
        || name.contains(char::is_control)
    {
        return Err(Problem::Request(
            422,
            "Choose a name of 1 to 40 characters.",
        ));
    }
    if password.chars().count() < 10 || password.len() > 1024 {
        return Err(Problem::Request(
            422,
            "Use at least 10 characters and at most 1,024 bytes for the password.",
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
        return Err(Problem::Request(
            403,
            "Registration is closed. Sign in with an existing account.",
        ));
    }
    let hash = sessions::hash_password(password)?;
    let tx = database::begin()?;
    let made = tx.query(
        "INSERT INTO accounts (name, password) VALUES (?1, ?2) ON CONFLICT DO NOTHING RETURNING id",
        &[text(name), Value::Text(hash)],
    )?;
    tx.commit()?;
    match made.rows.first().map(Vec::as_slice) {
        Some([Value::Integer(id)]) => Ok(*id),
        _ => Err(Problem::Request(409, "That name is taken.")),
    }
}

fn authenticate(name: &str, password: &str) -> Result<i64, Problem> {
    let found = database::query(
        "SELECT id, password FROM accounts WHERE name = ?1",
        &[text(name)],
    )?;
    if let Some([Value::Integer(id), Value::Text(hash)]) = found.rows.first().map(Vec::as_slice) {
        if sessions::verify_password(password, hash)? {
            return Ok(*id);
        }
    } else {
        // Do comparable work even if this account does not exist.
        sessions::hash_password(password)?;
    }
    Err(Problem::Request(401, "Check the name and password."))
}
