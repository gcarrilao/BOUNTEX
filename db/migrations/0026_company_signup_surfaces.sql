-- Per-asset signup surfaces: a program is modelled not as a single "has a login"
-- bit but as its set of self-serve B2C/B2B signup/register URLs, each with its
-- own difficulty. These come from bountyhound's signup_report register_urls
-- (internal federated-SSO logins — Google/Microsoft/Okta — are NOT self-serve
-- and never appear there). A surface can be flagged not-capturable (e.g. it
-- turned out to bounce to federated SSO): a flagged surface is hidden and stops
-- counting toward the program's worth. The "login" program label now means
-- "has >=1 capturable signup surface", so a program with zero surfaces, or whose
-- surfaces were all flagged, drops out of the "Worth a login" filter.
--
-- capturable / flag_reason are OPERATOR state: the periodic report sync upserts
-- url/signup/source but must never touch them, so a flag survives every sync.
CREATE TABLE IF NOT EXISTS company_signup_surfaces (
    id          BIGSERIAL PRIMARY KEY,
    company_id  BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    url         TEXT NOT NULL,
    signup      TEXT NOT NULL DEFAULT '',
    source      TEXT NOT NULL DEFAULT '',
    capturable  BOOLEAN NOT NULL DEFAULT TRUE,
    flag_reason TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (company_id, url)
);
CREATE INDEX IF NOT EXISTS idx_signup_surfaces_company ON company_signup_surfaces(company_id);
