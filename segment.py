"""Business-segment guess: Wikidata's 'industry' when there is one, otherwise a keyword
classifier over the home page title, description, keywords and visible text
(English, Portuguese and Spanish keywords). It is a heuristic and says how sure it is."""
import re

import net

SEGMENTS = {
    "Cybersecurity": "cybersecurity security firewall threat malware ransomware siem soc zero trust endpoint protection seguranca da informacao ciberseguranca ciberseguridad",
    "Information Technology / Software": "software saas cloud platform it services technology tecnologia sistemas desenvolvimento development erp data center datacenter digital transformation solucoes em ti outsourcing devops api",
    "Telecommunications": "telecom telecommunications broadband fiber fibra internet provider operadora mobile carrier telefonia 5g isp provedor",
    "Banking / Financial Services": "bank banking banco financial finance credit credito investment investimentos payments pagamentos fintech cartao card loan emprestimo asset management seguro de vida corretora",
    "Insurance": "insurance seguros seguradora seguro aseguradora reinsurance previdencia",
    "Healthcare / Hospitals": "hospital health saude salud clinic clinica medical medico patient paciente healthcare laboratorio exames diagnostico",
    "Pharmaceutical / Life Sciences": "pharmaceutical pharma farmaceutica medicamentos drugs biotech biotechnology vaccines vacinas laboratorio farmaceutico",
    "Education": "education educacao educacion university universidade universidad school escola colegio faculdade college students alunos ensino curso cursos academic learning",
    "Retail / E-commerce": "retail varejo shop store loja ecommerce e-commerce compras marketplace frete gratis promocao ofertas carrinho moda fashion",
    "Manufacturing / Industrial": "manufacturing industria industrial factory fabrica machinery maquinas equipamentos steel aco chemicals quimica plastics automation",
    "Energy / Utilities": "energy energia oil gas petroleo power electricity eletricidade utilities saneamento water agua solar renewable renovavel mining mineracao",
    "Government / Public Sector": "government governo gobierno ministry ministerio prefeitura municipality public sector setor publico secretaria tribunal federal estadual",
    "Media / Entertainment": "media midia news noticias tv television televisao radio streaming entertainment entretenimento publishing editora jornal revista",
    "Transportation / Logistics": "logistics logistica transport transporte shipping freight frete cargo airline aviation aerea rodoviaria delivery entregas supply chain",
    "Food & Beverage": "food alimentos alimenticios beverage bebidas restaurant restaurante foods nutrition nutricao agribusiness agronegocio",
    "Agriculture": "agriculture agricultura agro agronegocio farm fazenda crops grains graos seeds sementes livestock pecuaria",
    "Religious / Non-profit": "church igreja iglesia adventist adventista ministry ministerio faith fe gospel evangelho bible biblia nonprofit non-profit ong charity caridade mission missao religious",
    "Real Estate / Construction": "real estate imobiliaria imoveis construction construcao construtora engineering engenharia incorporadora property properties housing",
    "Automotive": "automotive automotivo cars carros vehicles veiculos motors dealership concessionaria auto parts autopecas",
    "Hospitality / Travel": "hotel hoteis travel viagens turismo tourism resort booking reservas hospitality",
    "Legal / Consulting": "law firm advocacia advogados legal consulting consultoria auditoria audit accounting contabilidade advisory",
}
_KW = {seg: [w for w in words.split()] for seg, words in SEGMENTS.items()}


def classify_segment(profile, hints):
    """hints: [(label, weight, sources)] from sources such as Wikidata (industry)."""
    if hints:
        best = sorted(hints, key=lambda h: -h[1])
        labels = []
        for lab, _, _ in best:
            if lab not in labels:
                labels.append(lab)
        srcs = sorted({s for h in best for s in h[2]})
        return {"label": labels[0][:1].upper() + labels[0][1:], "confidence": "high", "method": "industry from " + ", ".join(srcs),
                "also": labels[1:6], "sources": srcs, "description": profile.get("description", "")}
    text = " ".join(str(profile.get(k, "")) for k in ("title", "description", "keywords", "og_description", "site_name",
                                                       "kg_description", "kg_article"))
    body = (str(profile.get("text", ""))[:20000] + " " + str(profile.get("google_text", ""))[:20000]).strip()
    t1 = net.strip_accents(text).lower()
    t2 = net.strip_accents(body).lower()
    scores = {}
    matched = {}
    for seg, words in _KW.items():
        s = 0
        for w in words:
            rx = r"(?<![a-z])" + re.escape(w) + r"(?![a-z])"
            n1 = len(re.findall(rx, t1))
            n2 = min(len(re.findall(rx, t2)), 5)
            if n1 or n2:
                s += 3 * n1 + n2
                matched.setdefault(seg, []).append(w)
        if s:
            scores[seg] = s
    if not scores:
        return None
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    top, s = ranked[0]
    second = ranked[1][1] if len(ranked) > 1 else 0
    conf = "medium" if s >= 8 and s >= 1.5 * max(second, 1) else "low"
    return {"label": top, "confidence": conf, "method": "keywords on the home page" + (" and Google" if profile.get("kg_article") or profile.get("google_text") else ""),
            "keywords": matched[top][:10], "also": [r[0] for r in ranked[1:4]],
            "sources": ["website"] + (["google-kg"] if profile.get("kg_article") or profile.get("kg_description") else []) + (["google-paste"] if profile.get("google_text") else []), "description": profile.get("description", "")}
