"""Guard anti-identificatori reali (0.18.11).

Le fixture devono usare solo entita' sintetiche. I valori reali noti dei
casi di prova non sono scritti qui: sono presenti solo hash SHA-256 delle
forme normalizzate (token separati e forma compatta). Gli hash sono un
guardrail contro regressioni accidentali, non una misura di segretezza:
nomi brevi restano indovinabili per dizionario, quindi la protezione vera
e' non inserire i valori nel pacchetto.

Lo scan copre codice, tests, script, docs, esempi, file radice del
pacchetto, nomi file e testo estraibile dai PDF inclusi. Non copre
report/cache locali dell'utente, che non fanno parte del pacchetto.
"""
import hashlib
import re
import unicodedata
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCAN_DIRS = ("osintr", "tests", "scripts", "docs", "examples", ".github")
ROOT_SUFFIXES = {".md", ".toml", ".sh", ".yml", ".yaml", ".in"}
ROOT_PDFS = {"OSINTR-ampliamento-report.pdf"}
ROOT_NAMES = {"LICENSE", "NOTICE", "Dockerfile", "MANIFEST.in"}
SKIP_SUFFIXES = {".pyc", ".png", ".jpg", ".jpeg", ".gif", ".zip"}
TOKEN_RE = re.compile(r"[a-z0-9]+")

FORBIDDEN_HASHES = {
    "01097479acdc65208057f85a7b8f8b03f230df34bf33ced16044868ccfb09821",
    "04a328303410c499fb95682b1cacce6aa21f425e774c1be9de3af095ee7a55dd",
    "06a982cdfc204905a0936ca24113034f79ae0bd975d4dcf7d9ad288af9a111a1",
    "09650f1c6b7096f0507c711bd8bcea483c673019217ba960666fb823cbf6f1c3",
    "0c8d12be6764d266d025ed98111960f99e7897c9c30b5f037ca15a193f4e03ed",
    "0d26c67270bd4c3fe8804f40982593533048a8ec83a261fcadd4a2f442fe1385",
    "0ed91917c37398553efdaecb250d5174a03f064666fb23c1e3d80e77eb1fecd7",
    "0fa4ebffb0eaff1b31176f6df11cddeafab91a85bf91b5225dff3c283b4603a1",
    "10026d73b834542c7536afd55259033d9b812f553f361a5bf9552cd0f7db1d55",
    "10aa26838737ebd785bf35313d0442adab3b2a422f4cf972cf6e76659c112d10",
    "10ee467e7a75e9a6855eb9ca3a1bd5d8ea938548a4dbec268ffdf7f6d3bc9ca4",
    "113391a7841a3663e2ed89ec42b123904f55b13a32d0634a939de7dbee839be3",
    "1374c485eaf72bf805c1e989de37690daf815cab7fa0e860801a93c8fe1a379c",
    "16129e67f772a7fe226a55e3534d918c0587132cbf508962d8311062e372deee",
    "16659af0f2b8da9baa8146d0e99eb6c8fb011f37aa2c11eb1d1c8af93aae160a",
    "17ff850780ffc007068d37cc99ddce2b73cb3d27caf2cc5f673bb0d866e9ad7e",
    "18f1fea82b1537da805d76e8cf63907ef50ec15e3f4fc1bd91fa22e729b69967",
    "19891a623dbaf9d59dec0042be916add9d784d66877570a5f10bda05b567fc02",
    "199ba334c0b993f9d10c6eaa865ec4cec8a295ce68adce70e5d2ed74114b3fa7",
    "1f3516cd904ad77796ffe8b145252be81108902ffc9aeb01f7535f7a70ae2fac",
    "24ef914f74ff785b64fbfacd59400426997c1e7dff5c55579a21090822141061",
    "2683a8445c209486f5cc49626ad0e97de6ff494ce0043ec9238ef97158570e18",
    "27809e44cce8767b003d81ad7199cce3db8df5a99189136fdbbe5b87c453d8ae",
    "2871b203a6810bd782b4faa9bb2731ade02d3178e3a90db4d748c7c18299bbb1",
    "2a72bd018dbd8c43823a49b1f295d69c51a0f0073abac099302c99b4bf57a83d",
    "2af3b496c7c17a1e3975ad96763544e8cbfc00f94d33cdee17e27c0b8404b032",
    "2c18fa11d9992b58b359d5712d9eecc1e39e64dbc0ca8911d4fefb521cc9c240",
    "2d415194a3b7b704b9ae8d4a963afc423fd62932723f867e83e290736ce6435b",
    "2d5121bc4a53a4e19a712e6a551110dce0753e4151b102e5309658914acf8b70",
    "327c821d9f1df8fb0052d756f23e96585b2e6c1d548d6107b0be1efa8f585c69",
    "32a1437495283eb65e95f738930bb5db8ce609b61f69bb7a94bfce75b320b7ed",
    "33a1c1ef23ca47b08fc92d8a178b276c37a66feb6829434a769edabeb558630b",
    "36645f244b66f6042a412afae931e3db27ae64eb9f7ef135be2586c8bac02095",
    "37e6c8dba54c16a79309f364d7f9ce19053a66272e8f451cc9c5585abf6e72aa",
    "39456c81e76f0ec68a1ee068efff21f245b8cdfe94268b499b8f0876bce29e55",
    "3acd832ee20d51ebd2de19004c4cd99834005133d833dc7a47a11502ad78cfcd",
    "3b76b1cd5ae83b4944d74679c048d04e8bf023760eb40cdfdab49ba315e922e3",
    "3e17e10e558eb0619436044401eee2548bb6ac70d55bcf00b628161874cbc087",
    "422d47243149c5ea8af292badd87ad343f2a9b28665f2151a9409a8348fba1c0",
    "431852353fbeb9c4daaaf96f9a42f6ac89412606af04f3baae6aaf4bbccba83a",
    "441275de3b37fac5c247e31b77c52dd72c9fac29eed27d0e526affd47d05b7a9",
    "4434363dfe3159b71737c053e5204d2ebe0166d719793a6a8604d3b51c28da9f",
    "460c114435a6f60e95fd020b5e7be27f8fb2184681b2fd2e6bc63368ea321884",
    "46317a0db97835db1d830e78494c02e4785cb62f58aec4352cb5491b5f9297db",
    "472c94884b5884cc018685a7a686fe5cf7f11ef733f88ecceb3a3865f52c5780",
    "482b7aa1d3b2e643c258661be3f82d363486391109995791a65aaeaff06a7e39",
    "4a16743eb26a6a61ce46ff37527d5c47452ce74946367255ecb03f0b3cc63e5d",
    "4c1d765dc7d2cf17c3f4257bc13fb26befe3d99c9c368cd4e5f2f206301f0321",
    "4cc8005b0bc4ec803825edd26e372ca03777f47aa6e943554290e56f23f7f073",
    "4f4a404e14a2be985b088d39947da02be8df370cc80cdb1b4ba691d26049b49f",
    "502a53ee241c95814c85a189054634424ddf2378fd4dc29024359548184d5693",
    "50337ba0abc30a55ab9bf48762dc8fecb86422fff0f0d18ff88132778f66ec8e",
    "522cfde682e0b0d40436faf77a1dbbfb77ed97f328ee0773777fd2506edd2d2f",
    "5304bf07604210857a9b949baeae842fad02018e9ec34f03b5e0ae36a3399288",
    "538e5a876d58813a72842ecd0abe1769c81e90e333e310fa8cf6218f630866ca",
    "55eceaebe6b9d828715692577b59adf0700f93b19d90db78ab4fc364ea77d936",
    "5647a3a8516d2342949d1bb080f090d6d06c53874c2b6828a1b5347291efb9a1",
    "594304649c5c62bb64b85cfc0737f8cf88fc67557505bc49518721acd7f578ce",
    "5c330cdfe6038a6267f31ed8092788c2e2c9e2ca8dbab64030fef2f2ad8175cf",
    "5dec9c9122ad834658e8dc9f16694213257d4381bf99a3b5e8c0a311e812556e",
    "601b5075deb306700f30147c3827c294f368f4d82abf547b6c5d4dd71479ba62",
    "633f5388ad9f700699b8c746ba0fcf7af2e1ea9090cdad2d1b51a5db12dbe09f",
    "64b3c26da18e797d839b4af0f4cc91ba13b214acd9613296a7579002c0b5f585",
    "65d3cfe4ffa1dd14674d39a12811ef0e241c22cf6332e2f22c0551020a07c82a",
    "65db286081b0a35842adb17c99e5e8d37954f64cd6dca1d8a8459fc7e9938f20",
    "6669ad9f3f8b35b7cea5403fc1567b70f97313d7453190999b920837ba7a0a92",
    "6732756c54ceaa49d8783515186f880e0bfa261487e2ef802157e454215728af",
    "691a1b095331ceef76f27ea930038b66815018d283dea21f5bf1f97e4710509c",
    "6b0d34c7196d25ab2ac95303af274535d065b6fae9d055ac456f2a658d20ea59",
    "6b1de5cc588b216110cd414757f6c9dc9f65c230298f25ad52fb0cda5b5bcca9",
    "6c35e41d6451a47508e9e096b7ce27c038ad3bc4ebbd847d5f38e38547dbef29",
    "6e2d1bfd564f1e188d40d4c9c1d5b7cac169e220cca915856b9b80763c429d48",
    "6eba7f6eb692df4588cbf88fc0af100a18b8321ede0ef7909fd0b75778b2eb0e",
    "726ce0d4aa4bf4635c1d8e49c8a2a6cf2cda9c802aac0d2f678874857b0f2e81",
    "733948ec3e2246b75538300691c4a4807a13890cd222b23281efca47bab87277",
    "73d82473c582c552ca28b21150530fda95645b31e5c9edb2795bddb059623c08",
    "745dacf2b13ae743beafa4722a80c5eb46d6853326dd19955d349da2400e7734",
    "7610b2da9e78d9d89b8c75887c6e930dea5741e69a4948528d2ae953e454e07d",
    "7752f9c807a5136c7668412ae23c65b430f769efb2854b9230ac5fca67d3e8e5",
    "78022a25337f045a49e8481b93c146bb6b4b1fd38be76c5977df21d27e0421ab",
    "79889c4f16d89ccaf3982887d159b7357a600cedbf52ad1bf2d1c67d7b080583",
    "79f255aef807e7dc3629686777af7e3cb97118f6ad65fe08839d28f900ea1d46",
    "7a628385e328c022913da514d45a117ebe4498219f2dbd4cccd96c2f3b3d8719",
    "7d995268ca9fd498c58a6e44066f05e734342baa189d2ee0c2d5ec6da585b263",
    "7e8821d28e5163dcf54ae5f3961c46b4c3ff070746411d75ae902b8c99bab75e",
    "7eb75752063e3f5401efed44e75d79d52864ffd892ca3f3a2416b74e5c4a9685",
    "7eeeb37921c052522d140af24c5ba6eaf9be90637bc0afa2b85e52d7d3a0013d",
    "7f7e4601ae91b5f3270203da008945aaaf140e121031604765e02b86081dc9b1",
    "7f8cb9de9febc8818ed704e8f05bf47741ebb1a9b932a244cd4b61db693d794f",
    "80d956be14d6ae736257e3855305260b3b5177a5ea46c3e5fd93734776665fcf",
    "88fafe8378946dc3ef06920ecc91aee05634b2975e9c6ecb44a33e98969baee0",
    "898b2346f2388383785f7f011da8f0abd433745ac67e95fee04e49440fe7ea21",
    "92eecb10bea394af7bf49a3e5279648fafc1d2871b3e4eef7885f1ce4fe75a21",
    "931c93a1c321695cecd8114711bc1a6bfc9f92cea2b5e0bb753dd6c3867f57fc",
    "9447cd2433dd0e7e44e8b13fb06f0640aae6de4074c70e9112835395d7a57430",
    "994b8b389fa1e4b247d439b93a54255d8145409218dd7a3eb771dfeff7e92c42",
    "99e96202f601d2c70e6e1e69879ea46d3c368c65f4c6dc945fd78666a60a670a",
    "9a66768e1548b7646dfb448ca438948de1796e4dccd3ecf7d4e65758f6821d43",
    "9c15fb04fd29b525b0017b87631a5517276c09a273c7339c721f6b2dd43d7809",
    "9fd5129402b4232220b779bee1b44fcd622217e78b19a0f20534eda973280acb",
    "a1b74b136822f2cfe57605c13896957dc9bfa5c6224477b84ae4f4c821741b96",
    "a29efd9cadcbc2e3a7e1facdce02c95ba43e38cd1c41525b2589f1aadf2c9171",
    "a4746cd83d0a44803cd937343e789c3e8665e7f58bc49ad964fa13daf84c7de8",
    "a4b171a3ff7ec9235a4f53a617d1ff924c3313a85b55616f1e96cc1cae2bb726",
    "a4b3706db6deb6f326a86034781ce5747439dbb7c5ceafddfc9dae8ce15ac9c7",
    "a4b76393f3b2676b2c66af2c433117f3850db0037a04a781a77a6f22846993bb",
    "a4d4309bf71f5e384007ced906958fe348c1844732455166878d2b18b74261c1",
    "a6a32f015029dcb58c0fc2a06aeff7ef35edec43cadb45ce4363cb59141f9a2e",
    "a8fd078d85e8bb3dc78f6968d9954b6aa03766ab20dc7a10776a569fc4003ce2",
    "a92667ca9cd7b9e99091a12edcabd7f07c5637cc6cc5917af04fedf6207d0c25",
    "a9ac7e5d9ac0591d7953421717ffd587d672e863536a390167ec1e93fd6ce3a5",
    "aa3f747aa03354c66e4cdef79dd1561629b3d4cad0695e852d825421749ace86",
    "ab39b0297e97be4022b8203356a84601d27ffbdb03896d3a047cc8c670b01b79",
    "aca14e9be96b3dfee7cc759355dc66d871d59f52eb186d80f2f00d8bd5749f61",
    "b0fdfca9611096a2adb19c1aa6a214a7a56b94b401073d4a6cb7d4b10609fbae",
    "b703e22570527c628f652c0a8a2c95e2565576d96933d94a4efc6d36d02a1c53",
    "b86f24e82f054e1a8f6d492d621c0b3e1a320a9fc973371a9de13d80efc333b7",
    "b870451ca5f33572b90b283ba13bedff5f42aa66ca962203875f34071f280bb1",
    "b89babfe05093f7c00251c78239f7f56e6b197a9824c127e2a93bd1cab3ab098",
    "b9c0f0cd568263b8bea6d223ed976892cb2585711402b064b7cedfc5c1e28d95",
    "bb1a30e5e79cb1af800852cd239d71cd83aeef71f45bfcc22f656382674870d0",
    "be1506b18a06d53fd5262865cd9dd4065677b39f751377c0ab46e51a01337aca",
    "be6559c73d3371025679cd6e548a95cbcbc45b9130b27cd3cd477c94845a22e3",
    "c0dbd110638a048ba5bddb3a2347163a68d466ec383e5bde74c9bd2d4b08aaf7",
    "c1b046d0ec1c7d84e9b1cc720b40b12e321b772dd8567c93b62252f816b54c1b",
    "c7210bbf01e134ca0608313dfce06e26c6b56eae3f009be643018bb7804447a4",
    "c733669e3d8870a7dd918476a8721d9274ba7ad4c2f91d6f79d7cc59e77e6b3d",
    "c903f55aa8bff44282a08bb0c42f2c86e2879486abc7b18d34c19a4e6f9c2299",
    "c93267585f714ed2a7faee0176e4cda1b2eea06430f264475b3c17ff2fbaccca",
    "c962e7fa3140e72ca91d2ab2dd2027b091e17bd3c9d96dd98330fe77d1fbdbfa",
    "c984d0dd397eb3c6f5d35cf142f1c75ee112c497137c764ae11ff5fb6caeabc5",
    "d4b28e1b4384bdce23711cb68aff5ba8d63ae044f757f3e519b72c6262bcb4e1",
    "d7100e28c26a0118cba5b0aa7e41a9718da748bd0930b0917b891215b6039faf",
    "d90566dfc0d883a7492e703a51fc039936125c1e18480a69dc19f66546a756e8",
    "d931384ff98f3eb7e7f4c42a18b2042372f474bb9aa3607c50fe00ac1d1e6efe",
    "d95b2b190c2ea3be84c11b98d2c6f0bcd7002677c453b3fbaea8bb900fd11a92",
    "e411d012b8416e97eb2234345b919a192bec3c9854747e95ea3e5237cd4470e6",
    "e7a8e799ee7400a77f476865c0657d9eba4c32c565704e913faaeb6035e4e841",
    "e8880fd88fb2f84c065fe0f767b09d6d0385e6dc4ac003b44fbc4d23ef0ecff8",
    "e9ce162315572ac7938231b391803fa7596f684442b48e0adb3c275e6668c5cb",
    "ea9b0c44c3a6e6f3499bfe3c0ce24df9adf8bc1c88deb990f1cbb8b009fed52f",
    "eb74740153da3abdb9d5efd05cc584765e8fb5746d7fec222ceae12b8c84b5c2",
    "ec7b3b570d3837e52389d66b6e879dc10ba11d333071a33335e8f60ddd8b3c9b",
    "edf08bb0b97f87d6875359e0106bc2876d931641c042e17d622143052a69fc6c",
    "edff3c39a7dc62613821135b0b897af08ba0324b4cd34136874ce8b4cf506489",
    "eec0cc56acc2aece0bfc54570198ad8cc61a04675f6164107c63227c6fbc2b92",
    "ef5d0e93c6641ebc7893699666c9f39ccf1acbdd85cec68d77e255b22a645a67",
    "f54c7211fd8e8fc5a99e5aba46f225373885df9e860b2b5893aed81c8d5bce06",
    "f65c5c240ed757ce2f9012b605b1d33a7ede8a1ff65b63671d696a2a178f53a1",
    "f74b06758b9c2569ef35d82194d96cecc0fac2b3df81f7afa2c6e76299898547",
    "f7bd3a14f4a43f3df77e35a2d96d5b73a716947eec8206db1f701a6b32b9d6b7",
    "f822af13cf94a9ec5351bc3c95d9646ff31b96182abf52467c270ad80af92302",
    "f9f737059a20b4f55b72c7acc9146dfc0ba031f5b4c7503bdcddbf7157420168",
    "fa30070adbbeb8380514cda7e2f3dfba893e4d2094ce95faecfe19c088882692",
    "fae38a108aec2f9a9d712b306bc93fb0a60ee25388734f84d8f1746abadc59da",
    "fc89b40d80574e6506e0c9f8376768e4658ee21e32ced1ae76068f355bc128cf",
    "fe5836a5e7b830d35d115b02d3507a44f8ad2408b1ff8f9629beae8722ccf730",
}


def _tokens(text):
    folded = unicodedata.normalize("NFKD", text)
    folded = folded.encode("ascii", "ignore").decode("ascii").lower()
    return TOKEN_RE.findall(folded)


def _hash(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _contains_forbidden(text):
    tokens = _tokens(text)
    for size in range(1, 6):
        for start in range(0, len(tokens) - size + 1):
            chunk = tokens[start:start + size]
            if _hash(" ".join(chunk)) in FORBIDDEN_HASHES:
                return True
            if size > 1 and _hash("".join(chunk)) in FORBIDDEN_HASHES:
                return True
    return False


def _pdf_text(path):
    raw = path.read_bytes()
    parts = [raw.decode("latin-1", "ignore")]
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.S):
        try:
            parts.append(zlib.decompress(match.group(1)).decode("latin-1", "ignore"))
        except Exception:
            continue
    return "\n".join(parts)


def _package_files():
    files = []
    for name in SCAN_DIRS:
        base = ROOT / name
        if base.is_dir():
            files.extend(p for p in base.rglob("*") if p.is_file())
    for path in ROOT.iterdir():
        if path.is_file() and (path.suffix in ROOT_SUFFIXES or path.name in ROOT_NAMES or path.name in ROOT_PDFS):
            files.append(path)
    return [
        p for p in files
        if "__pycache__" not in p.parts
        and p.suffix not in SKIP_SUFFIXES
        and p.name != Path(__file__).name
    ]


class TestNoRealCaseIdentifiers(unittest.TestCase):
    def test_package_has_no_known_real_identifiers(self):
        offenders = []
        for path in _package_files():
            rel = str(path.relative_to(ROOT))
            if _contains_forbidden(rel):
                offenders.append(rel + " (nome file)")
                continue
            try:
                text = _pdf_text(path) if path.suffix == ".pdf" else path.read_text(
                    encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if _contains_forbidden(text):
                offenders.append(rel)
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
