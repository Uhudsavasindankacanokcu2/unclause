//! 44 deterministic contract & Terms-of-Service clause analyzers (US + EU/UK 93/13/EEC)
//! with statutory carve-out FP suppression and optional custom JSON/TOML playbook overlays.

use crate::ingest::{split_clauses, ClauseChunk};
use crate::playbook::Playbook;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
    }

    pub fn weight(&self) -> u32 {
        match self {
            Severity::Critical => 25,
            Severity::High => 15,
            Severity::Medium => 8,
            Severity::Low => 3,
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClauseRule {
    pub id: &'static str,
    pub family: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub required_groups: &'static [&'static [&'static str]],
    pub suppress_if_any: &'static [&'static str],
    pub explanation: &'static str,
    pub redline: &'static str,
    pub statute: &'static str,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: String,
    pub family: String,
    pub title: String,
    pub severity: Severity,
    pub line: usize,
    pub excerpt: String,
    pub explanation: String,
    pub redline: String,
    pub statute: String,
}

#[derive(Debug, Clone)]
pub struct AuditReport {
    pub risk_score: u32,
    pub suppressed_carveouts: usize,
    pub findings: Vec<Finding>,
}

pub static RULES: &[ClauseRule] = &[
    // ==================== EMPLOYMENT & CONTRACTOR (EMP-01..08) ====================
    ClauseRule {
        id: "EMP-01",
        family: "employment",
        title: "Off-duty or prior-inventions IP assignment overreach",
        severity: Severity::Critical,
        required_groups: &[
            &["assign", "assigns", "hereby assigns", "sole property"],
            &["all inventions", "any invention", "prior inventions", "ideas", "intellectual property"],
            &["whether or not", "outside business hours", "at any time", "conceived", "prior to"],
        ],
        suppress_if_any: &[
            "2870",
            "rcw 49.44.140",
            "765 ilcs 1060",
            "own time without using",
            "entirely on employee's own time",
            "excludes prior inventions",
        ],
        explanation: "Assigns off-duty or pre-existing personal projects to the employer without a statutory carve-out.",
        redline: "Exclude inventions developed entirely on Employee's own time without Company equipment, supplies, facilities, or trade secrets, and attach Schedule A listing prior inventions (Cal. Lab. Code § 2870).",
        statute: "Cal. Lab. Code § 2870; Wash. RCW 49.44.140; Ill. 765 ILCS 1060/2",
    },
    ClauseRule {
        id: "EMP-02",
        family: "employment",
        title: "Post-employment non-compete restriction",
        severity: Severity::Critical,
        required_groups: &[
            &["non-compete", "not compete", "shall not engage", "competing business"],
            &["after termination", "following termination", "months", "years", "worldwide", "radius"],
        ],
        suppress_if_any: &["where prohibited by law", "void in california", "does not restrict post-employment"],
        explanation: "Restricts working in your field after leaving, often unenforceable or overly broad in geography and duration.",
        redline: "Delete post-employment non-compete; rely strictly on narrowly tailored confidentiality and trade-secret obligations.",
        statute: "Cal. Bus. & Prof. Code § 16600; Minn. Stat. § 181.988",
    },
    ClauseRule {
        id: "EMP-03",
        family: "employment",
        title: "Broad customer or coworker non-solicitation",
        severity: Severity::High,
        required_groups: &[
            &["non-solicitation", "not solicit", "shall not solicit", "induce or encourage"],
            &["employees", "customers", "clients", "contractors", "prospective"],
        ],
        suppress_if_any: &["general job postings", "unsolicited inquiries"],
        explanation: "Bans recruiting former colleagues or contacting prospective clients, even via public job listings.",
        redline: "Carve out general public job postings and unsolicited inbound contact, and limit scope to direct reports for 6 months.",
        statute: "Cal. Bus. & Prof. Code § 16600; Edwards v. Arthur Andersen",
    },
    ClauseRule {
        id: "EMP-04",
        family: "employment",
        title: "Training repayment or signing-bonus clawback (TRAP)",
        severity: Severity::High,
        required_groups: &[
            &["repay", "reimburse", "clawback", "repayment"],
            &["training", "relocation", "signing bonus", "tuition", "liquidated damages"],
        ],
        suppress_if_any: &["pro-rated monthly", "waived upon involuntary termination"],
        explanation: "Requires full repayment of training or bonuses on exit without pro-rating or involuntary-termination protection.",
        redline: "Pro-rate repayment monthly over 12 months and waive repayment completely if terminated without Cause or for Good Reason.",
        statute: "Cal. Lab. Code § 2802; CFPB TRAP guidance",
    },
    ClauseRule {
        id: "EMP-05",
        family: "employment",
        title: "Perpetual moral-rights and irrevocable power of attorney waiver",
        severity: Severity::Medium,
        required_groups: &[
            &["moral rights", "power of attorney", "attorney-in-fact"],
            &["irrevocably", "waives", "forever", "perpetual"],
        ],
        suppress_if_any: &["limited solely to work-for-hire"],
        explanation: "Grants irrevocable power of attorney to sign IP filings in your name indefinitely.",
        redline: "Limit power of attorney strictly to executing patent/copyright assignments for Covered Inventions if Employee cannot be reached after 30 days written notice.",
        statute: "17 U.S.C. § 106A (VARA)",
    },
    ClauseRule {
        id: "EMP-06",
        family: "employment",
        title: "Asymmetric termination notice or unpaid overtime waiver",
        severity: Severity::Medium,
        required_groups: &[
            &["at-will", "without notice", "unpaid overtime", "no additional compensation"],
            &["employee must provide", "days written notice", "regardless of hours"],
        ],
        suppress_if_any: &["mutual notice", "exempt under flsa"],
        explanation: "Allows instant employer termination while forcing long employee notice or uncompensated overtime.",
        redline: "Make notice periods strictly mutual (e.g., 14 days by either party) and preserve statutory wage/overtime rights.",
        statute: "29 U.S.C. § 207 (FLSA)",
    },
    ClauseRule {
        id: "EMP-07",
        family: "employment",
        title: "Broad non-disparagement gag lacking whistleblower carve-out",
        severity: Severity::High,
        required_groups: &[
            &["non-disparagement", "not disparage", "negative statements", "derogatory"],
            &["company", "officers", "directors", "products", "perpetual"],
        ],
        suppress_if_any: &[
            "nothing in this agreement prevents",
            "protected concerted activity",
            "whistleblower",
            "nlra",
            "sec rule 21f",
        ],
        explanation: "Broad gag clause without an explicit carve-out for regulators, legal testimony, or protected labor rights.",
        redline: "Make non-disparagement mutual and add explicit carve-outs for truthful statements to government agencies, SEC/EEOC/NLRB, and legal process.",
        statute: "NLRA § 7 (McLaren Macomb); SEC Rule 21F-17(a); Speak Out Act",
    },
    ClauseRule {
        id: "EMP-08",
        family: "employment",
        title: "Unilateral handbook or compensation plan modification",
        severity: Severity::Medium,
        required_groups: &[
            &["sole discretion", "at any time without notice", "reserves the right to modify"],
            &["compensation", "commission", "benefits", "handbook", "equity"],
        ],
        suppress_if_any: &["prospective only", "mutual written agreement"],
        explanation: "Lets the employer alter commission or compensation rules retroactively without mutual consent.",
        redline: "Changes to compensation or commission structures apply prospectively only with 30 days advance written notice and do not reduce earned wages.",
        statute: "State wage-payment statutes",
    },

    // ==================== SAAS, CLOUD & AI TERMS (SAAS-01..08) ====================
    ClauseRule {
        id: "SAAS-01",
        family: "saas",
        title: "AI / ML model training license over customer data",
        severity: Severity::Critical,
        required_groups: &[
            &["train", "training", "machine learning", "artificial intelligence", "foundation models"],
            &["customer data", "your content", "user content", "inputs", "outputs", "prompts"],
        ],
        suppress_if_any: &[
            "will not use",
            "shall not use",
            "does not use",
            "never train",
            "do not train",
            "will not train",
            "opt-out by default",
        ],
        explanation: "Permits the vendor to train AI/ML models on your private inputs, code, or files without an opt-out.",
        redline: "Provider shall not use Customer Data, inputs, or outputs to train, fine-tune, or evaluate any machine learning or AI models without explicit opt-in consent.",
        statute: "GDPR Art. 6; CCPA/CPRA § 1798.100",
    },
    ClauseRule {
        id: "SAAS-02",
        family: "saas",
        title: "Silent auto-renewal with narrow cancellation window",
        severity: Severity::High,
        required_groups: &[
            &["automatically renew", "auto-renew", "automatic renewal"],
            &["60 days", "90 days", "prior to renewal", "additional term", "non-cancelable"],
        ],
        suppress_if_any: &["cancel at any time", "reminder 30 days prior"],
        explanation: "Locks you into another full annual term unless you cancel 60-90 days ahead.",
        redline: "Require affirmative written renewal or allow cancellation up to 15 days before renewal after a 30-day email reminder.",
        statute: "Cal. Bus. & Prof. Code § 17602 (ARL); NY GBL § 527-a",
    },
    ClauseRule {
        id: "SAAS-03",
        family: "saas",
        title: "Uncapped unilateral price increases",
        severity: Severity::Medium,
        required_groups: &[
            &["increase fees", "change pricing", "adjust prices", "modify fees"],
            &["sole discretion", "at any time", "without limit", "upon renewal"],
        ],
        suppress_if_any: &["not to exceed 5%", "capped at cpi", "capped at 3%"],
        explanation: "Allows arbitrary fee spikes at renewal or mid-term with no percentage cap.",
        redline: "Cap annual renewal price increases at the lesser of CPI or 5% with at least 60 days advance written notice.",
        statute: "Commercial SaaS standard",
    },
    ClauseRule {
        id: "SAAS-04",
        family: "saas",
        title: "Ultra-low vendor liability cap ($100 or < 3 months fees)",
        severity: Severity::High,
        required_groups: &[
            &["aggregate liability", "total liability", "maximum liability"],
            &["$100", "one hundred dollars", "one month", "1 month", "fees paid in the preceding 30 days"],
        ],
        suppress_if_any: &["twelve (12) months", "12 months", "super-cap"],
        explanation: "Caps vendor liability to $100 or 1 month of fees even for data breaches or gross negligence.",
        redline: "Set general liability cap to 12 months of fees paid/payable, with a 2x-3x super-cap for confidentiality, data breach, and IP indemnity.",
        statute: "UCC § 2-719",
    },
    ClauseRule {
        id: "SAAS-05",
        family: "saas",
        title: "One-way customer indemnification",
        severity: Severity::High,
        required_groups: &[
            &["indemnify", "hold harmless", "defend and indemnify"],
            &["customer shall indemnify", "you agree to indemnify", "any claim arising out of your use"],
        ],
        suppress_if_any: &["provider shall indemnify", "mutual indemnification"],
        explanation: "Forces the customer to cover vendor legal fees without reciprocal IP/breach indemnification from the vendor.",
        redline: "Make indemnification mutual: Provider indemnifies Customer against third-party IP infringement and security breaches caused by Provider.",
        statute: "Commercial SaaS standard",
    },
    ClauseRule {
        id: "SAAS-06",
        family: "saas",
        title: "Immediate termination or data deletion without export window",
        severity: Severity::High,
        required_groups: &[
            &["delete your data", "permanently delete", "immediately terminate", "suspend without notice"],
            &["sole discretion", "no obligation to retain", "without liability", "for any reason"],
        ],
        suppress_if_any: &["30 days to export", "export window", "data portability"],
        explanation: "Lets the provider terminate accounts and wipe data immediately without a guaranteed export period.",
        redline: "Guarantee at least 30 days post-termination read-only access and machine-readable data export (JSON/CSV/SQLite) prior to deletion.",
        statute: "EU Data Act Art. 23-25",
    },
    ClauseRule {
        id: "SAAS-07",
        family: "saas",
        title: "Perpetual irrevocable worldwide license to user content",
        severity: Severity::High,
        required_groups: &[
            &["perpetual", "irrevocable", "worldwide", "royalty-free"],
            &["sublicensable", "derivative works", "transferable"],
            &["content", "submissions", "uploads", "materials"],
        ],
        suppress_if_any: &["solely to provide the service", "terminates when you delete"],
        explanation: "Grants a permanent transferable license over your uploaded work that survives account deletion.",
        redline: "Narrow license strictly to hosting, displaying, and transmitting Customer Content solely to provide the Service, terminating upon deletion.",
        statute: "17 U.S.C. § 204",
    },
    ClauseRule {
        id: "SAAS-08",
        family: "saas",
        title: "Unannounced vendor audit right at customer expense",
        severity: Severity::Medium,
        required_groups: &[
            &["right to audit", "audit your records", "inspect your systems"],
            &["without notice", "at customer's expense", "reimburse audit costs", "any time"],
        ],
        suppress_if_any: &["once per year", "30 days prior written notice"],
        explanation: "Allows intrusive audits without notice or forces the customer to pay audit fees.",
        redline: "Limit audits to once per 12 months with 30 days written notice during business hours at Provider's expense, subject to NDA.",
        statute: "Enterprise software licensing standard",
    },

    // ==================== DISPUTE RESOLUTION (DISP-01..07) ====================
    ClauseRule {
        id: "DISP-01",
        family: "dispute",
        title: "Mandatory binding arbitration and class-action waiver without opt-out",
        severity: Severity::Critical,
        required_groups: &[
            &["binding arbitration", "mandatory arbitration", "arbitrated"],
            &["class action", "class-action", "representative action", "waive any right"],
        ],
        suppress_if_any: &["opt out within 30 days", "30-day opt-out", "right to opt out"],
        explanation: "Strips your right to go to court or join a class action with no 30-day opt-out mechanism.",
        redline: "Delete mandatory arbitration or add a clear 30-day opt-out right and small-claims court carve-out.",
        statute: "9 U.S.C. § 2 (FAA); Ending Forced Arbitration Act (EFAA)",
    },
    ClauseRule {
        id: "DISP-02",
        family: "dispute",
        title: "Inconvenient or foreign exclusive forum selection",
        severity: Severity::Medium,
        required_groups: &[
            &["exclusive jurisdiction", "exclusive venue", "courts located in"],
            &["cayman", "singapore", "london", "delaware", "ireland", "switzerland", "waive any objection"],
        ],
        suppress_if_any: &["consumer's home jurisdiction", "mandatory local consumer law"],
        explanation: "Forces disputes into a distant jurisdiction while waiving forum non conveniens objections.",
        redline: "Use neutral venue or defendant's principal place of business, preserving mandatory local consumer forum rights.",
        statute: "Brussels I bis Reg. Art. 18",
    },
    ClauseRule {
        id: "DISP-03",
        family: "dispute",
        title: "Shortened statute of limitations (< 1 year)",
        severity: Severity::High,
        required_groups: &[
            &["claim must be brought", "cause of action", "permanently barred", "statute of limitations"],
            &["six months", "6 months", "90 days", "ninety days", "one (1) year", "within 1 year"],
        ],
        suppress_if_any: &["statutory limitations period applies"],
        explanation: "Artificially cuts the legal window to bring a claim down to 90 days - 1 year.",
        redline: "Delete contractual limitations shortening; apply the applicable statutory limitations period.",
        statute: "State contract limitations statutes",
    },
    ClauseRule {
        id: "DISP-04",
        family: "dispute",
        title: "One-way attorney-fees shifting",
        severity: Severity::High,
        required_groups: &[
            &["attorneys' fees", "attorney fees", "legal fees", "costs of collection"],
            &["customer shall pay", "borrower shall pay", "tenant shall pay", "you agree to pay"],
        ],
        suppress_if_any: &["prevailing party", "reciprocal"],
        explanation: "Makes only you pay the other side's lawyers even if you prevail.",
        redline: "Make fee-shifting strictly reciprocal so only the prevailing party recovers reasonable attorneys' fees.",
        statute: "Cal. Civ. Code § 1717 (reciprocal fee statute)",
    },
    ClauseRule {
        id: "DISP-05",
        family: "dispute",
        title: "Pre-dispute jury trial waiver",
        severity: Severity::Medium,
        required_groups: &[
            &["waive", "waives", "waiver of"],
            &["trial by jury", "jury trial"],
        ],
        suppress_if_any: &["where prohibited by applicable law"],
        explanation: "Waives constitutional right to a jury trial in advance (void in California and Georgia).",
        redline: "Remove pre-dispute jury trial waiver or restrict strictly to jurisdictions where enforceable.",
        statute: "Grafton Partners v. Superior Court (Cal.)",
    },
    ClauseRule {
        id: "DISP-06",
        family: "dispute",
        title: "Asymmetric injunctive-relief carve-out",
        severity: Severity::Medium,
        required_groups: &[
            &["injunctive relief", "equitable relief"],
            &["without posting bond", "without bond", "company may seek"],
        ],
        suppress_if_any: &["either party may seek"],
        explanation: "Lets only the vendor/employer bypass arbitration and seek injunctions without posting bond.",
        redline: "Make equitable/injunctive relief rights strictly mutual for both parties.",
        statute: "Unconscionability doctrine (Armendariz)",
    },
    ClauseRule {
        id: "DISP-07",
        family: "dispute",
        title: "Confidential arbitration gag order",
        severity: Severity::Low,
        required_groups: &[
            &["arbitration", "proceedings", "award"],
            &["strictly confidential", "shall not disclose the existence"],
        ],
        suppress_if_any: &["except as required by law", "regulatory authorities"],
        explanation: "Prohibits disclosing arbitration outcomes even to regulators or legal advisors.",
        redline: "Allow disclosures to legal/tax advisors, regulators, and as required by law.",
        statute: "Public policy / whistleblower rules",
    },

    // ==================== LEASE, LOAN & FINANCE (FIN-01..07) ====================
    ClauseRule {
        id: "FIN-01",
        family: "finance",
        title: "Confession of judgment (cognovit) clause",
        severity: Severity::Critical,
        required_groups: &[
            &["confess judgment", "confession of judgment", "cognovit"],
            &["without notice", "without trial", "attorney", "enter judgment"],
        ],
        suppress_if_any: &["void for consumer transactions"],
        explanation: "Lets a creditor enter a court judgment against you without a hearing or notice.",
        redline: "Strike confession-of-judgment clause in full; require standard judicial notice and due process.",
        statute: "16 CFR § 444.2 (FTC Credit Practices Rule)",
    },
    ClauseRule {
        id: "FIN-02",
        family: "finance",
        title: "Irrevocable wage assignment or ACH sweep without notice",
        severity: Severity::Critical,
        required_groups: &[
            &["wage assignment", "garnish wages", "debit your account", "ach debit"],
            &["irrevocable", "without notice", "at any time", "automatic withdrawal"],
        ],
        suppress_if_any: &["revocable at any time", "10 days advance notice"],
        explanation: "Authorizes automatic bank debits or wage assignment without revocation or advance notice.",
        redline: "Make electronic payment authorization revocable at any time with 3 business days notice under EFTA.",
        statute: "15 U.S.C. § 1693e (EFTA / Reg E); 16 CFR § 444.2",
    },
    ClauseRule {
        id: "FIN-03",
        family: "finance",
        title: "Punitive late-fee or excessive default interest rate",
        severity: Severity::High,
        required_groups: &[
            &["default interest", "late fee", "late charge", "finance charge"],
            &["24%", "25%", "30%", "36%", "compounded daily", "10% of monthly rent"],
        ],
        suppress_if_any: &["maximum rate permitted by law", "grace period of 10 days"],
        explanation: "Imposes steep compounding default interest or excessive late fees without a statutory grace period.",
        redline: "Add a 5-10 day grace period and cap late fees at 5% or the statutory maximum, with simple non-compounding interest.",
        statute: "State usury & residential landlord-tenant codes",
    },
    ClauseRule {
        id: "FIN-04",
        family: "finance",
        title: "Unlimited joint-and-several personal guarantee",
        severity: Severity::High,
        required_groups: &[
            &["personal guarantee", "personally guarantee", "jointly and severally"],
            &["unconditional", "unlimited", "continuing guarantee", "all obligations"],
        ],
        suppress_if_any: &["capped at", "burn-down"],
        explanation: "Exposes personal assets unconditionally for corporate or co-tenant obligations.",
        redline: "Remove personal guarantee or cap liability to a fixed dollar ceiling with automatic burn-down after 12 on-time payments.",
        statute: "Commercial guaranty practice",
    },
    ClauseRule {
        id: "FIN-05",
        family: "finance",
        title: "Landlord entry without advance notice",
        severity: Severity::High,
        required_groups: &[
            &["landlord may enter", "right to enter the premises", "access the premises"],
            &["at any time", "without notice", "without prior notice"],
        ],
        suppress_if_any: &["24 hours", "48 hours", "except in an emergency"],
        explanation: "Permits landlord entry at any time without mandatory 24-48 hour notice for non-emergencies.",
        redline: "Require at least 24 hours written notice during normal business hours except in genuine life/property emergencies.",
        statute: "Cal. Civ. Code § 1954; URLTA § 3.103",
    },
    ClauseRule {
        id: "FIN-06",
        family: "finance",
        title: "Automatic security-deposit forfeiture or non-refundable fee",
        severity: Severity::Medium,
        required_groups: &[
            &["security deposit", "deposit"],
            &["automatically forfeited", "non-refundable", "retained as liquidated damages"],
        ],
        suppress_if_any: &["itemized statement", "ordinary wear and tear"],
        explanation: "Forfeits security deposit automatically without itemized repair accounting or wear-and-tear exclusion.",
        redline: "Return security deposit within 21-30 days minus itemized actual damages beyond normal wear and tear.",
        statute: "Cal. Civ. Code § 1950.5; NY GOL § 7-108",
    },
    ClauseRule {
        id: "FIN-07",
        family: "finance",
        title: "Early prepayment penalty",
        severity: Severity::Medium,
        required_groups: &[
            &["prepayment penalty", "early payoff fee", "yield maintenance"],
            &["loan", "principal", "balance", "early repayment"],
        ],
        suppress_if_any: &["without penalty", "no prepayment penalty"],
        explanation: "Penalizes paying off principal early.",
        redline: "Allow full or partial prepayment of principal at any time without penalty or fee.",
        statute: "15 U.S.C. § 1639c (TILA)",
    },

    // ==================== PRIVACY & DATA (PRIV-01..06) ====================
    ClauseRule {
        id: "PRIV-01",
        family: "privacy",
        title: "Sale or sharing of personal data with third-party data brokers",
        severity: Severity::Critical,
        required_groups: &[
            &["sell", "monetize", "share with third-party", "data brokers", "advertising partners"],
            &["personal information", "personal data", "browsing history", "location data"],
        ],
        suppress_if_any: &["we do not sell", "never sell", "do not sell or share"],
        explanation: "Authorizes selling or brokering personal, browsing, or location data to third parties.",
        redline: "Prohibit selling or cross-context behavioral sharing of personal data; restrict subprocessors strictly to core service delivery.",
        statute: "CCPA/CPRA § 1798.120; GDPR Art. 6",
    },
    ClauseRule {
        id: "PRIV-02",
        family: "privacy",
        title: "Indefinite biometric or voiceprint retention",
        severity: Severity::Critical,
        required_groups: &[
            &["biometric", "faceprint", "voiceprint", "facial recognition", "fingerprint"],
            &["collect", "store", "retain", "indefinitely", "share"],
        ],
        suppress_if_any: &["deleted within", "explicit written release", "do not collect biometric"],
        explanation: "Collects or retains biometric identifiers without a written retention/destruction schedule.",
        redline: "Require explicit opt-in consent and permanent destruction of biometric identifiers within 30 days of purpose completion.",
        statute: "Illinois BIPA (740 ILCS 14/15)",
    },
    ClauseRule {
        id: "PRIV-03",
        family: "privacy",
        title: "Cross-device telemetry and background tracking",
        severity: Severity::Medium,
        required_groups: &[
            &["cross-device", "fingerprinting", "precise geolocation", "background location", "keystrokes"],
            &["track", "collect", "monitor", "telemetry"],
        ],
        suppress_if_any: &["opt-in only", "disabled by default"],
        explanation: "Tracks precise location, device fingerprints, or activity across unrelated apps and devices.",
        redline: "Disable cross-device tracking and precise geolocation by default unless explicitly enabled per session.",
        statute: "ePrivacy Directive Art. 5(3); FTC Section 5",
    },
    ClauseRule {
        id: "PRIV-04",
        family: "privacy",
        title: "Retroactive privacy policy changes without consent",
        severity: Severity::High,
        required_groups: &[
            &["modify this privacy policy", "change these terms", "update this policy"],
            &["continued use constitutes acceptance", "effective immediately", "without notice", "retroactive"],
        ],
        suppress_if_any: &["30 days prior notice", "material changes require affirmative consent"],
        explanation: "Allows silent policy weakening effective immediately upon posting.",
        redline: "Require 30 days email notice for material privacy changes and affirmative opt-in before weakening protections on previously collected data.",
        statute: "FTC deceptive practices precedent",
    },
    ClauseRule {
        id: "PRIV-05",
        family: "privacy",
        title: "Waiver or delay of security breach notification",
        severity: Severity::High,
        required_groups: &[
            &["data breach", "security incident", "unauthorized access"],
            &["no obligation to notify", "sole discretion to determine", "waive notification"],
        ],
        suppress_if_any: &["within 72 hours", "without undue delay"],
        explanation: "Removes or delays mandatory notice when your data is exposed in a breach.",
        redline: "Require written breach notification without undue delay and no later than 72 hours after confirmation.",
        statute: "GDPR Art. 33; Cal. Civ. Code § 1798.82",
    },
    ClauseRule {
        id: "PRIV-06",
        family: "privacy",
        title: "Unrestricted affiliate and corporate-group data pooling",
        severity: Severity::Low,
        required_groups: &[
            &["affiliates", "subsidiaries", "corporate family", "parent company"],
            &["any purpose", "unrestricted", "combine your data", "share all information"],
        ],
        suppress_if_any: &["bound by equivalent confidentiality"],
        explanation: "Pools personal/business data across unrelated corporate affiliates for arbitrary purposes.",
        redline: "Restrict affiliate access strictly to entities providing contracted services under equivalent confidentiality and security obligations.",
        statute: "GDPR Art. 5(1)(b) purpose limitation",
    },
    // ==================== EU / UK UNFAIR CONTRACT TERMS (EU-01..08) ====================
    ClauseRule {
        id: "EU-01",
        family: "eu_consumer",
        title: "Unilateral price increase without penalty-free termination right",
        severity: Severity::High,
        required_groups: &[
            &["increase prices", "modify fees", "change pricing", "adjust subscription fees"],
            &["at any time", "sole discretion", "without consent", "effective immediately"],
        ],
        suppress_if_any: &[
            "right to cancel",
            "terminate without penalty",
            "free of charge",
            "30 days prior written notice",
        ],
        explanation: "Raises contract prices unilaterally without giving the customer a right to cancel penalty-free.",
        redline: "Provide at least 30 days written notice before any price increase and grant the customer an unconditional right to terminate free of charge prior to the effective date.",
        statute: "EU Directive 93/13/EEC Annex 1(l); UK Consumer Rights Act 2015 Sch. 2 para. 12",
    },
    ClauseRule {
        id: "EU-02",
        family: "eu_consumer",
        title: "Incorporation of hidden or unprovided terms by reference",
        severity: Severity::High,
        required_groups: &[
            &["incorporated by reference", "terms available upon request", "additional policies posted"],
            &["binding", "deemed accepted", "agree to be bound", "without prior notice"],
        ],
        suppress_if_any: &["provided prior to execution", "attached as an exhibit"],
        explanation: "Irrevocably binds a party to external policies they had no real opportunity to inspect before signing.",
        redline: "Attach all incorporated policies at signing and state that subsequent URL updates do not materially reduce customer rights without written consent.",
        statute: "EU Directive 93/13/EEC Annex 1(i); UK CRA 2015 Sch. 2 para. 10",
    },
    ClauseRule {
        id: "EU-03",
        family: "eu_consumer",
        title: "Disproportionate cancellation forfeiture without reciprocal vendor penalty",
        severity: Severity::High,
        required_groups: &[
            &["non-refundable deposit", "forfeit all sums paid", "retain all prepayments", "cancellation fee of 100%"],
            &["if customer cancels", "upon cancellation", "even if we cancel", "no refund under any circumstances"],
        ],
        suppress_if_any: &["pro-rata refund", "reciprocal compensation", "equivalent compensation"],
        explanation: "Forfeits full prepayments on cancellation without providing reciprocal compensation if the vendor cancels.",
        redline: "Limit cancellation charges to verifiable out-of-pocket costs and provide full pro-rata refund plus reciprocal remedies if the supplier cancels.",
        statute: "EU Directive 93/13/EEC Annex 1(d), (e); UK CRA 2015 Sch. 2 para. 4-6",
    },
    ClauseRule {
        id: "EU-04",
        family: "eu_consumer",
        title: "Exclusion of mandatory statutory warranty or conformity remedies",
        severity: Severity::Critical,
        required_groups: &[
            &["exclude all warranties", "no statutory warranty", "waive all legal guarantees", "sold strictly as-is"],
            &["no remedy", "including statutory", "waives any right to repair", "no replacement or refund"],
        ],
        suppress_if_any: &[
            "does not affect your statutory rights",
            "statutory warranty remains unaffected",
            "to the extent permitted by mandatory law",
        ],
        explanation: "Purports to strip non-waivable EU/UK statutory conformity, repair, replacement, and refund guarantees.",
        redline: "Add explicit savings clause: 'Nothing in this agreement excludes or limits your mandatory statutory conformity or warranty rights.'",
        statute: "Directive (EU) 2019/771 Art. 10 & 21; UK Consumer Rights Act 2015 s.9-11 & s.31",
    },
    ClauseRule {
        id: "EU-05",
        family: "eu_consumer",
        title: "Waiver of 14-day EU/UK distance-selling withdrawal right",
        severity: Severity::High,
        required_groups: &[
            &["right of withdrawal", "cooling-off period", "14-day", "fourteen day"],
            &["waive", "no cooling-off", "not applicable", "forfeit withdrawal"],
        ],
        suppress_if_any: &[
            "express prior consent for immediate digital performance",
            "model withdrawal form",
            "may withdraw within 14 days",
        ],
        explanation: "Strips the statutory 14-day EU/UK distance-contract cancellation right without lawful digital-content acknowledgement.",
        redline: "Preserve the 14-day statutory withdrawal period and include the standard EU/UK withdrawal form.",
        statute: "EU Consumer Rights Directive 2011/83/EU Art. 9 & Art. 16(m); UK CCR 2013 Reg. 29",
    },
    ClauseRule {
        id: "EU-06",
        family: "eu_consumer",
        title: "Foreign exclusive jurisdiction stripping home-country consumer courts",
        severity: Severity::High,
        required_groups: &[
            &["exclusive jurisdiction", "sole venue", "courts of delaware", "courts of california"],
            &["irrevocably submits", "waives any objection to venue", "consumer", "worldwide users"],
        ],
        suppress_if_any: &[
            "mandatory consumer protection laws of your country of residence",
            "courts of your habitual residence",
        ],
        explanation: "Forces EU/UK individuals into distant foreign courts, contradicting mandatory consumer forum protections.",
        redline: "Preserve the consumer's right to bring claims in the courts of their country of habitual residence under mandatory local consumer law.",
        statute: "Brussels Ia Regulation (EU) 1215/2012 Art. 18-19; EU Directive 93/13/EEC Annex 1(q)",
    },
    ClauseRule {
        id: "EU-07",
        family: "eu_consumer",
        title: "Unilateral contract assignment weakening customer guarantees",
        severity: Severity::Medium,
        required_groups: &[
            &["assign this agreement", "transfer our rights and obligations"],
            &["without your consent", "without notice", "to any third party"],
        ],
        suppress_if_any: &[
            "without reducing your guarantees",
            "does not diminish customer rights",
            "prior written consent",
        ],
        explanation: "Allows unilateral assignment to an unknown third party without preserving existing guarantees or exit rights.",
        redline: "Require that any assignment shall not reduce customer guarantees and grant termination rights upon assignment to an unrelated third party.",
        statute: "EU Directive 93/13/EEC Annex 1(p); UK CRA 2015 Sch. 2 para. 19",
    },
    ClauseRule {
        id: "EU-08",
        family: "eu_consumer",
        title: "Missing GDPR Art. 28 processor or Art. 46 transfer safeguards",
        severity: Severity::High,
        required_groups: &[
            &["international data transfer", "transfer personal data outside the eea", "sub-processors"],
            &["without safeguards", "no data processing addendum", "waive standard contractual clauses", "without prior notice"],
        ],
        suppress_if_any: &[
            "standard contractual clauses",
            "eu-us data privacy framework",
            "adequacy decision",
            "gdpr article 28",
        ],
        explanation: "Transfers EEA/UK personal data abroad or engages sub-processors without GDPR Art. 28/46 safeguards.",
        redline: "Incorporate a GDPR Art. 28 Data Processing Addendum, EU Standard Contractual Clauses (2021/914), and 30-day prior notice for new sub-processors.",
        statute: "GDPR Art. 28 & Art. 46 (Commission Implementing Decision 2021/914)",
    },
];

pub fn audit_text(text: &str) -> AuditReport {
    audit_text_with_playbook(text, None)
}

pub fn audit_text_with_playbook(text: &str, playbook: Option<&Playbook>) -> AuditReport {
    let chunks = split_clauses(text);
    audit_chunks_with_playbook(&chunks, playbook)
}

pub fn audit_chunks(chunks: &[ClauseChunk]) -> AuditReport {
    audit_chunks_with_playbook(chunks, None)
}

pub fn audit_chunks_with_playbook(
    chunks: &[ClauseChunk],
    playbook: Option<&Playbook>,
) -> AuditReport {
    let mut findings = Vec::new();
    let mut suppressed = 0usize;
    let mut seen_rules: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    for chunk in chunks {
        let lower = chunk.text.to_lowercase();
        for rule in RULES {
            if let Some(pb) = playbook {
                if pb.disable.contains(rule.id) {
                    continue;
                }
            }
            if seen_rules.contains(rule.id) {
                continue;
            }
            let all_groups_match = rule
                .required_groups
                .iter()
                .all(|grp| grp.iter().any(|kw| lower.contains(kw)));
            if !all_groups_match {
                continue;
            }
            if rule.suppress_if_any.iter().any(|s| lower.contains(s)) {
                suppressed += 1;
                continue;
            }
            seen_rules.insert(rule.id.to_string());
            let excerpt: String = chunk.text.chars().take(180).collect();
            findings.push(Finding {
                rule_id: rule.id.to_string(),
                family: rule.family.to_string(),
                title: rule.title.to_string(),
                severity: rule.severity,
                line: chunk.line,
                excerpt,
                explanation: rule.explanation.to_string(),
                redline: rule.redline.to_string(),
                statute: rule.statute.to_string(),
            });
        }

        if let Some(pb) = playbook {
            for rule in &pb.rules {
                if pb.disable.contains(&rule.id) || seen_rules.contains(&rule.id) {
                    continue;
                }
                let all_groups_match = rule
                    .required_groups
                    .iter()
                    .all(|grp| grp.iter().any(|kw| lower.contains(kw.as_str())));
                if !all_groups_match {
                    continue;
                }
                if rule
                    .suppress_if_any
                    .iter()
                    .any(|s| lower.contains(s.as_str()))
                {
                    suppressed += 1;
                    continue;
                }
                seen_rules.insert(rule.id.clone());
                let excerpt: String = chunk.text.chars().take(180).collect();
                findings.push(Finding {
                    rule_id: rule.id.clone(),
                    family: rule.family.clone(),
                    title: rule.title.clone(),
                    severity: rule.severity,
                    line: chunk.line,
                    excerpt,
                    explanation: rule.explanation.clone(),
                    redline: rule.redline.clone(),
                    statute: rule.statute.clone(),
                });
            }
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.line.cmp(&b.line))
    });
    let raw_score: u32 = findings.iter().map(|f| f.severity.weight()).sum();
    AuditReport {
        risk_score: raw_score.min(100),
        suppressed_carveouts: suppressed,
        findings,
    }
}
