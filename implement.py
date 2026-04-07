# --- 1. DONNÉES DU SYSTÈME ---
MAC_LEVELS = {"Public": 1, "Interne": 2, "Confidentiel": 3, "Très sensible": 4}

users = {
    "Dr_Marie": {"role": "Médecin", "clearance": 3},
    "Infirmiere_Ana": {"role": "Infirmière", "clearance": 3},
    "Patient_X": {"role": "Patient", "clearance": 3},
    "RespRH_Sonia": {"role": "Responsable RH", "clearance": 4}
}

resources = {
    "dossier_medical_X": {
        "classification": 3, 
        "owner": "Dr_Marie", 
        "dac_delegation": {"Infirmiere_Ana": ["read"], "Patient_X": ["read"]}
    },
    "dossier_psychiatrique_Y": {
        "classification": 4, 
        "owner": "Dr_Marie", 
        "dac_delegation": {}
    }
}

rbac_permissions = {
    "Patient": {"read": True, "write": False},
    "Infirmière": {"read": True, "write": False},
    "Médecin": {"read": True, "write": True},
    "Responsable RH": {"read": True, "write": True}
}

# --- 2. FONCTION DE CONTRÔLE D'ACCÈS ---
def can_access(username, resource_name, action):
    if username not in users or resource_name not in resources:
        return False, "Erreur : Utilisateur ou ressource introuvable."

    user = users[username]
    resource = resources[resource_name]

    # Vérification RBAC
    role = user["role"]
    if not rbac_permissions.get(role, {}).get(action, False):
        return False, f"Refusé (RBAC) : Le rôle '{role}' n'a pas la permission '{action}'."

    # Vérification MAC
    user_level = user["clearance"]
    resource_level = resource["classification"]
    if action == "read" and user_level < resource_level:
        return False, "Refusé (MAC) : Habilitation insuffisante pour la lecture (No Read Up)."
    elif action == "write" and user_level > resource_level:
        return False, "Refusé (MAC) : Interdiction d'écrire vers un niveau inférieur (No Write Down)."

    # Vérification DAC
    is_owner = (resource["owner"] == username)
    has_delegation = action in resource.get("dac_delegation", {}).get(username, [])
    if not is_owner and not has_delegation:
        return False, "Refusé (DAC) : Ni propriétaire, ni autorisé par délégation."

    return True, "Autorisé : L'accès respecte RBAC, MAC et DAC."


# --- 3. TESTS D'EXÉCUTION (Pour voir le résultat) ---
print("--- DÉBUT DES TESTS ---")

# Test 1 : L'infirmière essaie de lire un dossier standard (Doit être autorisé via délégation DAC)
decision, message = can_access("Infirmiere_Ana", "dossier_medical_X", "read")
print(f"Test 1 (Infirmière lit dossier) -> {message}")

# Test 2 : L'infirmière essaie d'écrire dans un dossier standard (Refusé par RBAC, elle n'a que "read")
decision, message = can_access("Infirmiere_Ana", "dossier_medical_X", "write")
print(f"Test 2 (Infirmière écrit dossier) -> {message}")

# Test 3 : Le médecin essaie de lire un dossier psychiatrique très sensible (Refusé par MAC, niveau 4 requis, il a 3)
decision, message = can_access("Dr_Marie", "dossier_psychiatrique_Y", "read")
print(f"Test 3 (Médecin lit dossier psy) -> {message}")