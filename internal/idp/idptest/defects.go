package idptest

// Defect is a switch of the fake. Set one or more with Fake.Set; each makes
// exactly one rule of the provider layer fail (or one form appear), so that a
// test can prove that rule.
type Defect string

// Defects of the ID token.
const (
	WrongAudience             Defect = "wrong_audience"
	AudienceListWithoutClient Defect = "audience_list_without_client"
	AudienceListWithAzp       Defect = "audience_list_with_azp" // valid: two audiences and azp is the client
	AudienceListNoAzp         Defect = "audience_list_no_azp"   // two audiences, no azp
	AudienceListOtherAzp      Defect = "audience_list_other_azp"
	OtherAzp                  Defect = "other_azp"
	WrongIssuer               Defect = "wrong_issuer"
	IssuerWithoutScheme       Defect = "issuer_without_scheme" // the issuer without "https://" (Google's second form)
	Expired                   Defect = "expired"
	NotYetValid               Defect = "not_yet_valid"
	IssuedInFuture            Defect = "issued_in_future"
	NoExpiry                  Defect = "no_expiry"
	BadSignature              Defect = "bad_signature"
	AlgNone                   Defect = "alg_none"
	AlgHS256                  Defect = "alg_hs256" // HMAC with the public key as the secret
	AlgRS384                  Defect = "alg_rs384"
	NonceMismatch             Defect = "nonce_mismatch"
	NoNonce                   Defect = "no_nonce"
	UnknownKid                Defect = "unknown_kid"
	NoKid                     Defect = "no_kid"
	NoSubject                 Defect = "no_subject"
	LongSubject               Defect = "long_subject"
	HugeToken                 Defect = "huge_token"
	NoIDToken                 Defect = "no_id_token"
	NoEmail                   Defect = "no_email"

	EmailVerifiedStringTrue  Defect = "email_verified_string_true"
	EmailVerifiedStringFalse Defect = "email_verified_string_false"
	EmailVerifiedMissing     Defect = "email_verified_missing"
	EmailVerifiedNumber      Defect = "email_verified_number"
	EmailVerifiedStringUpper Defect = "email_verified_string_upper"
	PrivateEmailString       Defect = "private_email_string"
	PrivateEmailStringFalse  Defect = "private_email_string_false"
)

// Defects of the endpoints.
const (
	Token500           Defect = "token_500"
	TokenRedirect      Defect = "token_redirect"
	TokenBodyHuge      Defect = "token_body_huge"
	TokenNotJSON       Defect = "token_not_json"
	TokenInvalidGrant  Defect = "token_invalid_grant"
	TokenInvalidClient Defect = "token_invalid_client"
	SlowToken          Defect = "slow_token"
	SlowJWKS           Defect = "slow_jwks"
	JWKS500            Defect = "jwks_500"
	JWKSRedirect       Defect = "jwks_redirect"
	JWKSHuge           Defect = "jwks_huge"
	JWKSWeakKeys       Defect = "jwks_weak_keys" // only a 1024-bit RSA key and an EC key
)
