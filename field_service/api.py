import frappe
import base64

@frappe.whitelist( allow_guest=True )
def mobile_login(usr, pwd):
    try:
        login_manager = frappe.auth.LoginManager()
        login_manager.authenticate(user=usr, pwd=pwd)
        login_manager.post_login()
    except frappe.exceptions.AuthenticationError:
        frappe.clear_messages()
        frappe.local.response["message"] = {
            "success_key":0,
            "message":"Authentication Error!"
        }

        return

    user = frappe.get_doc('User', frappe.session.user)

    key = ""
    secret = ""
    if not user.api_key or not user.api_secret:
        key, secret = generate_keys(frappe.session.user)
    else:
        key = user.api_key
        secret = user.get_password("api_secret")

    encoded_api_secret = base64.b64encode(secret.encode())
    encoded_api_key = base64.b64encode(key.encode())

    frappe.response["message"] = {
        "success_key":1,
        "message":"Authentication success",
        "sid":frappe.session.sid,
        "api_key":str(encoded_api_key),
        "api_secret":str(encoded_api_secret),
        "username":user.username,
        "email":user.email
    }

def generate_keys(user):
    user_details = frappe.get_doc('User', user)

    if not user_details.api_secret:
        api_secret = frappe.generate_hash(length=15)
        # frappe.db.set_value('User', user, 'api_secret', api_secret)
        user_details.api_secret = api_secret
    else:
        api_secret = user_details.get_password("api_secret")

    if not user_details.api_key:
        api_key = frappe.generate_hash(length=15)
        # frappe.db.set_value('User', user, 'api_key', api_key)
        user_details.api_key = api_key
    else:
        api_key = user_details.api_key

    user_details.save(ignore_permissions=True)
    frappe.db.commit()

    return api_key, api_secret