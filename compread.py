import os

from dotenv import load_dotenv
from ldap3 import Server, Connection, ALL
from ldap3.utils.dn import parse_dn
from tabulate import tabulate
import argparse

load_dotenv()  # Загружает переменные из файла .env
ldap_server = os.getenv("LDAP_SERVER")
ldap_user = os.getenv("LDAP_USER")
ldap_password = os.getenv("LDAP_PASSWORD")
base_dn = os.getenv("BASE_DN")


def truncate_string(text, max_len):
    text = str(text)
    return (text[:max_len] + '...') if len(text) > max_len else text


def extract_managed(dn_value, usesearch=False):
    if not dn_value:
        return make_red("Unknown")
    parsed = parse_dn(str(dn_value))
    if parsed and parsed[0][0].upper() == "CN":
        return search_val_light(parsed[0][1], usesearch)
    return str(dn_value)


def search_val_light(text, usesearch=False):
    if usesearch:
        return make_green(text)
    return text


def make_green(text):
    return f"\033[92m{text}\033[0m"


def make_bold(text):
    return f"\033[1m{text}\033[0m"


def make_red(text):
    return f"\033[91m{text}\033[0m"


parser = argparse.ArgumentParser()
parser.add_argument('-n', '--name', type=str, help='search by user surname')
args = parser.parse_args()
search_managedby = args.name

server = Server(ldap_server, get_info=ALL)
conn = Connection(server, ldap_user, ldap_password, auto_bind=True)

user_filter = f'(&(objectClass=user)(cn=*{search_managedby}*))'

conn.search(
    search_base=base_dn,
    search_filter=user_filter,
    attributes=['distinguishedName']
)

if not conn.entries:
    computer_filter = '(objectClass=computer)'
else:
    user_dns = [entry.entry_dn for entry in conn.entries]

    if len(user_dns) == 1:
        computer_filter = f'(&(objectClass=computer)(managedBy={user_dns[0]}))'
    else:
        or_conditions = "".join([f"(managedBy={dn})" for dn in user_dns])
        computer_filter = f'(&(objectClass=computer)(|{or_conditions}))'

conn.search(
    search_base=base_dn,
    search_filter=computer_filter,
    attributes=['cn', 'operatingSystem', 'managedBy', 'description']
)

formatted_table = []

for entry in conn.entries:
    formatted_table.append({
        "Name": search_val_light(str(entry.cn), search_managedby) if 'cn' in entry else '',
        "OS": truncate_string(entry.operatingSystem, max_len=30) if 'operatingSystem' in entry else make_red('Unknown'),
        "Managed": extract_managed(entry.managedBy, search_managedby) if 'managedBy' in entry else make_red('Unknown'),
        "Description": str(entry.description) if 'description' in entry else ''
    })
formatted_head = {f"{key}": f"{make_bold(key)}" for key in formatted_table[0].keys()}

print(tabulate(formatted_table, headers=formatted_head, tablefmt="fancy_grid"))
