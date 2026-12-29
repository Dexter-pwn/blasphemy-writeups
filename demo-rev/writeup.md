# Crackme XOR — Blasphemy
> Reverse engineering d'un petit binaire ELF : on le lit, on comprend la vérification, et on reconstruit le flag caractère par caractère.

**Événement :** Blasphemy Lab · **Catégorie :** reverse · **Difficulté :** facile · **Date :** 2026-12-27

**Flag :** `BLS{x0r_1s_n0t_crypt0}`

## 1. Reconnaissance : à qui on a affaire

Avant de plonger dans le désassembleur, on regarde le fichier de l'extérieur. Trois commandes suffisent pour savoir comment on va l'attaquer.

`file` nous apprend que `crackme` est un binaire **ELF 64 bits** compilé en **PIE** (son code est chargé à une adresse aléatoire à chaque exécution) et **stripped** : les noms de fonctions ont été retirés. `checksec` confirme que toutes les protections classiques sont actives, et `strings` ne laisse échapper qu'un message d'usage et un cri de victoire.

Autrement dit : peu de chances de trouver le flag en clair, et pas de débordement de pile facile à exploiter. La bonne approche est de **comprendre ce que fait le programme**.

![Terminal : file, checksec et strings sur crackme](assets/recon.svg)
*file + checksec + strings — le binaire est bien protégé, et presque muet.*

### Fiche technique

On ouvre ensuite le binaire dans Ghidra (ou IDA / Binary Ninja). Après le point d'entrée `main`, on repère rapidement un appel à une fonction qui prend un seul argument — `argv[1]`, le candidat envoyé par l'utilisateur — et qui renvoie vrai ou faux. On la renomme `check_flag` : c'est tout ce qui nous intéresse.

| Élément | Ce qu'on observe | Conséquence |
| --- | --- | --- |
| Format | ELF 64 bits, PIE | Adresses variables → on raisonne en décalages |
| Symboles | strippés | Il faut nommer soi-même les fonctions |
| Protections | Full RELRO, Canary, NX | Pas de corruption mémoire simple |
| Cœur de la logique | `check_flag(argv[1])` | Le flag est comparé ici, ligne par ligne |

## 2. Lire la vérification

`check_flag` tient en une quinzaine de lignes. On la découpe en trois morceaux : les filtres, la boucle de transformation, puis l'appelant.

Première étape, deux filtres très simples. Le programme refuse tout candidat qui ne fait pas **exactement 22 caractères**. Ensuite, il impose le format : le flag doit commencer par `BLS{` et se terminer par `}`. Il ne reste donc que **17 caractères inconnus** à retrouver, aux positions 4 à 20.

```c
int check_flag(const char *input) {
    if (strlen(input) != 22)
        return 0;

    if (strncmp(input, "BLS{", 4) != 0 || input[21] != '}')
        return 0;
```
*Deux conditions d'entrée : la taille, puis le format.*

Vient ensuite la boucle principale. Pour chaque caractère `input[i]`, le programme calcule `input[i] ^ (0x5A + i)` puis compare le résultat à `mask[i - 4]`. L'opérateur `^` est le **XOR** (« ou exclusif ») : appliqué deux fois avec la même valeur, il annule l'effet — c'est donc une opération réversible.

La clé `0x5A + i` change à chaque position : chaque caractère a son propre mélange. En fin de boucle, `acc` additionne les octets déchiffrés et la fonction exige que le total vaille `0x2F5`.

| Position `i` | Clé `0x5A + i` | Octet `mask[i-4]` | `clé XOR octet` |
| --- | --- | --- | --- |
| 4 | `0x5E` | `0x26` | `x` (0x78) |
| 5 | `0x5F` | `0x6F` | `0` (0x30) |
| 6 | `0x60` | `0x12` | `r` (0x72) |

Sur ces trois exemples, on voit déjà apparaître le début du flag : `x0r`.

```c
    uint32_t acc = 0;
    for (int i = 4; i < 21; i++) {
        uint8_t v = (uint8_t)input[i] ^ (uint8_t)(0x5A + i);
        if (v != mask[i - 4])
            return 0;
        acc += v;
    }

    return acc == 0x2F5; /* checksum final */
}
```
*La transformation : un XOR par position, puis un checksum global.*

Reste à savoir qui appelle `check_flag`. Le `main` se contente de lire `argv[1]`, d'appeler la fonction et d'afficher `Bien joue !` si elle renvoie autre chose que zéro. Le bandeau et le message d'usage confirment le format attendu — et servent surtout à l'ambiance.

```c
int main(int argc, char **argv) {
    puts("=== Blasphemy crackme ===");
    if (argc != 2) {
        puts("usage: crackme <flag>");
        return 1;
    }
    if (check_flag(argv[1])) {
        puts("Bien joue !");
        return 0;
    }
    puts("Rate.");
    return 1;
}
```
*main() : un simple aiguillage vers check_flag().*

## 3. Inverser la vérification

Toutes les opérations de `check_flag` sont réversibles. Pour retrouver le flag, il suffit donc de refaire le chemin à l'envers, en commençant par la comparaison.

Puisque la comparaison arrive **après** le XOR, il suffit de refaire le même XOR : `mask[i - 4] ^ (0x5A + i)` redonne `input[i]`. On boucle sur les 17 positions, on emballe le résultat entre `BLS{` et `}`, et on obtient le candidat.

Le checksum `acc == 0x2F5` n'a pas besoin d'être « cassé » séparément : si les 17 octets déchiffrés sont les bons, leur somme est forcément la bonne. C'est juste une vérification redondante.

```python
mask = [
    0x26, 0x6F, 0x12, 0x3E, 0x53, 0x10, 0x3B, 0x0B, 0x56, 0x13,
    0x37, 0x0A, 0x18, 0x12, 0x1C, 0x19, 0x5E,
]

body = "".join(chr(mask[i - 4] ^ (0x5A + i)) for i in range(4, 21))
flag = "BLS{" + body + "}"
print(flag)
```
*solve.py — huit lignes suffisent à renverser la transformation.*

On lance le script : il affiche `BLS{x0r_1s_n0t_crypt0}`. On passe ce candidat au binaire, qui répond **« Bien joue ! »** et se termine avec le code 0. L'analyse est terminée : le programme ne fait rien d'autre que cette vérification.

![Terminal : le solveur affiche le flag et crackme le valide](assets/solve.svg)
*Le solveur retrouve le flag, et le binaire le confirme.*

## En résumé

Ce crackme est un binaire Linux qui attend un flag de 22 caractères commençant par `BLS{` et finissant par `}`. Pour chaque caractère intérieur, il mélange sa valeur avec une clé qui dépend de sa position (un XOR avec 0x5A + la position), compare le résultat à une table de 17 octets cachée dans le programme, puis vérifie que la somme de tous les caractères déchiffrés vaut 0x2F5. Comme un XOR s'annule en refaisant exactement le même XOR, il suffit de recalculer chaque caractère à partir de la table et de sa clé pour retrouver le flag : **BLS{x0r_1s_n0t_crypt0}**, que le binaire accepte avec le message « Bien joue ! ». Il n'y avait aucun piège mémoire à contourner, juste un petit algorithme de chiffrement à lire et à remettre à l'endroit.
