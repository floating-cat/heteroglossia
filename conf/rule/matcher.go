package rule

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"net/netip"
	"regexp"
	"strings"

	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/gaissmai/bart"
)

type Matcher struct {
	domainFullAndSuffixMatcher domainFullAndSuffixMatcher
	domainRegexMatcher         []regexp.Regexp
	ipCidrMatcher              *bart.Fast[any]
	bakedMatchRules            []string
}

const (
	domainFullPrefix   = "domain-full/"
	domainSuffixPrefix = "domain-suffix/"
	domainRegexPrefix  = "domain-regex/"
	ipPrefix           = "ip/"
	cidrPrefix         = "cidr/"
	domainTagPrefix    = "domain-tag/"
	ipSetTagPrefix     = "ip-set-tag/"
)

var allRulePrefixes = []string{
	domainFullPrefix, domainSuffixPrefix, domainRegexPrefix,
	ipPrefix, cidrPrefix, domainTagPrefix, ipSetTagPrefix,
}

func newMatcher(matchRules []string) *Matcher {
	return &Matcher{domainFullAndSuffixMatcher: newDomainFullAndSuffixMatcher(), bakedMatchRules: matchRules}
}

func (matcher *Matcher) CopyWithBakedRulesOnly() *Matcher {
	return newMatcher(matcher.bakedMatchRules)
}

func (matcher *Matcher) SetupRulesData(rulesQueryStore *DomainIPSetRulesQueryStore) error {
	var domainRegexMatcher []regexp.Regexp
	ipPrefixSet := new(bart.Fast[any])

	var err error
	var regex *regexp.Regexp
	for i, rule := range matcher.bakedMatchRules {
		switch {
		case strings.HasPrefix(rule, domainFullPrefix):
			domain := strings.TrimPrefix(rule, domainFullPrefix)
			err = validateDomainRule(domain)
			if err != nil {
				break
			}
			matcher.domainFullAndSuffixMatcher.addDomainFullRule(domain)

		case strings.HasPrefix(rule, domainSuffixPrefix):
			domain := strings.TrimPrefix(rule, domainSuffixPrefix)
			err = validateDomainRule(domain)
			if err != nil {
				break
			}
			matcher.domainFullAndSuffixMatcher.addDomainSuffixRule(domain)

		case strings.HasPrefix(rule, domainRegexPrefix):
			domainRegex := strings.TrimPrefix(rule, domainRegexPrefix)
			regex, err = compileDomainRegex(domainRegex)
			if err != nil {
				break
			}
			domainRegexMatcher = append(domainRegexMatcher, *regex)

		case strings.HasPrefix(rule, ipPrefix):
			ip := strings.TrimPrefix(rule, ipPrefix)
			var addr netip.Addr
			addr, err = netip.ParseAddr(ip)
			if err != nil {
				break
			}
			var prefix netip.Prefix
			prefix, err = toPrefixUnmapped(addr, addr.BitLen())
			if err != nil {
				break
			}
			ipPrefixSet.Insert(prefix, nil)

		case strings.HasPrefix(rule, cidrPrefix):
			cidr := strings.TrimPrefix(rule, cidrPrefix)
			var prefix netip.Prefix
			prefix, err = netip.ParsePrefix(cidr)
			if err != nil {
				break
			}
			prefix, err = toPrefixUnmapped(prefix.Addr(), prefix.Bits())
			if err != nil {
				break
			}
			ipPrefixSet.Insert(prefix, nil)

		case strings.HasPrefix(rule, domainTagPrefix):
			domainTag := strings.TrimPrefix(rule, domainTagPrefix)
			err = rulesQueryStore.queryDomainRulesByTag(domainTag, func(domainType domainType, domain string) error {
				switch domainType {
				case domainFull:
					err := validateDomainRule(domain)
					if err != nil {
						return err
					}
					matcher.domainFullAndSuffixMatcher.addDomainFullRule(domain)
				case domainSuffix:
					err := validateDomainRule(domain)
					if err != nil {
						return err
					}
					matcher.domainFullAndSuffixMatcher.addDomainSuffixRule(domain)
				case domainKeyword:
					regex, err := regexp.Compile("^.*" + regexp.QuoteMeta(strings.ToLower(domain)) + ".*$")
					if err != nil {
						return err
					}
					domainRegexMatcher = append(domainRegexMatcher, *regex)
				case domainRegex:
					regex, err := compileDomainRegex(domain)
					if err != nil {
						return err
					}
					domainRegexMatcher = append(domainRegexMatcher, *regex)
				}
				return nil
			})

		case strings.HasPrefix(rule, ipSetTagPrefix):
			ipSetTag := strings.TrimPrefix(rule, ipSetTagPrefix)
			err = rulesQueryStore.queryIPSetRulesByTag(ipSetTag, func(ip netip.Addr, bits int) error {
				prefix, err := toPrefixUnmapped(ip, bits)
				if err != nil {
					return err
				}
				ipPrefixSet.Insert(prefix, nil)
				return nil
			})
		default:
			return errors.Newf("'match.[%v]' (%q) has an unknown prefix; valid prefixes are: %v",
				i+1, rule, strings.Join(allRulePrefixes, ", "))
		}
		if err != nil {
			return errors.Newf("fail to parse 'match.[%v]' (%q): %v", i+1, rule, err.Error())
		}
	}

	matcher.domainRegexMatcher = domainRegexMatcher
	matcher.ipCidrMatcher = ipPrefixSet
	return nil
}

func (matcher *Matcher) MatchDomain(domain string) bool {
	domain = strings.ToLower(trimDomainRootDot(domain))
	if matcher.domainFullAndSuffixMatcher.match(domain) {
		return true
	}
	for _, regex := range matcher.domainRegexMatcher {
		if regex.MatchString(domain) {
			return true
		}
	}
	return false
}

func (matcher *Matcher) MatchIP(ip *netip.Addr) bool {
	return matcher.ipCidrMatcher.Contains(ip.Unmap())
}

func (matcher *Matcher) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var matchRules []string
	err := json.UnmarshalDecode(dec, &matchRules)
	if err != nil {
		return errors.New("fail to parse 'match' rules", err)
	}

	createdMatcher := newMatcher(matchRules)
	*matcher = *createdMatcher
	return nil
}

func validateDomainRule(domain string) error {
	trimmed := trimDomainRootDot(domain)
	if !netutil.IsHostname(trimmed) {
		return errors.Newf("domain %q does not conform to RFC 1123", domain)
	}
	return nil
}

// compileDomainRegex compiles pattern to match domains regardless of case.
func compileDomainRegex(pattern string) (*regexp.Regexp, error) {
	regex, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		// Prefer the error for the pattern itself, which doesn't show the
		// "(?i)" the user didn't write.
		_, patternErr := regexp.Compile(pattern)
		if patternErr != nil {
			err = patternErr
		}
		return nil, errors.WithStack(err)
	}
	return regex, nil
}

// bart.Fast doesn't support IPv4-in-IPv6 addresses, so unmap them
func toPrefixUnmapped(ip netip.Addr, bits int) (netip.Prefix, error) {
	if ip.Is4In6() {
		return errors.WithStack2(ip.Unmap().Prefix(bits - 96))
	}
	return errors.WithStack2(ip.Prefix(bits))
}
