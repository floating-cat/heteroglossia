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
	domainKeywords             []string
	domainRegexMatcher         []regexp.Regexp
	ipCIDRMatcher              *bart.Fast[any]
	bakedMatchRules            []string
}

const (
	domainFullType   = "domain-full"
	domainSuffixType = "domain-suffix"
	domainRegexType  = "domain-regex"
	ipType           = "ip"
	cidrType         = "cidr"
	domainTagType    = "domain-tag"
	ipSetTagType     = "ip-set-tag"
)

var allRuleTypes = []string{
	domainFullType, domainSuffixType, domainRegexType,
	ipType, cidrType, domainTagType, ipSetTagType,
}

func newMatcher(matchRules []string) *Matcher {
	return &Matcher{domainFullAndSuffixMatcher: newDomainFullAndSuffixMatcher(), bakedMatchRules: matchRules}
}

func (matcher *Matcher) CopyWithBakedRulesOnly() *Matcher {
	return newMatcher(matcher.bakedMatchRules)
}

func (matcher *Matcher) SetupRulesData(rulesQueryStore *DomainIPSetRulesQueryStore) error {
	var domainKeywords []string
	var domainRegexMatcher []regexp.Regexp
	ipPrefixSet := new(bart.Fast[any])

	var err error
	var regex *regexp.Regexp
	for i, rule := range matcher.bakedMatchRules {
		ruleType, value, found := strings.Cut(rule, "/")
		if !found {
			return unknownRuleTypeError(i, rule)
		}
		switch ruleType {
		case domainFullType:
			err = validateDomainRule(value)
			if err != nil {
				break
			}
			matcher.domainFullAndSuffixMatcher.addDomainFullRule(value)

		case domainSuffixType:
			err = validateDomainRule(value)
			if err != nil {
				break
			}
			matcher.domainFullAndSuffixMatcher.addDomainSuffixRule(value)

		case domainRegexType:
			regex, err = compileDomainRegex(value)
			if err != nil {
				break
			}
			domainRegexMatcher = append(domainRegexMatcher, *regex)

		case ipType:
			var addr netip.Addr
			addr, err = netip.ParseAddr(value)
			if err != nil {
				break
			}
			var prefix netip.Prefix
			prefix, err = toPrefixUnmapped(addr, addr.BitLen())
			if err != nil {
				break
			}
			ipPrefixSet.Insert(prefix, nil)

		case cidrType:
			var prefix netip.Prefix
			prefix, err = netip.ParsePrefix(value)
			if err != nil {
				break
			}
			prefix, err = toPrefixUnmapped(prefix.Addr(), prefix.Bits())
			if err != nil {
				break
			}
			ipPrefixSet.Insert(prefix, nil)

		case domainTagType:
			err = rulesQueryStore.queryDomainRulesByTag(value, func(domainType domainType, domain string) error {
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
					// MatchDomain lowercases its input, so store the
					// keywords in lowercase too.
					domainKeywords = append(domainKeywords, strings.ToLower(domain))
				case domainRegex:
					regex, err := compileDomainRegex(domain)
					if err != nil {
						return err
					}
					domainRegexMatcher = append(domainRegexMatcher, *regex)
				}
				return nil
			})

		case ipSetTagType:
			err = rulesQueryStore.queryIPSetRulesByTag(value, func(ip netip.Addr, bits int) error {
				prefix, err := toPrefixUnmapped(ip, bits)
				if err != nil {
					return err
				}
				ipPrefixSet.Insert(prefix, nil)
				return nil
			})
		default:
			return unknownRuleTypeError(i, rule)
		}
		if err != nil {
			return errors.Newf("fail to parse 'match.[%v]' (%q): %v", i+1, rule, err)
		}
	}

	matcher.domainKeywords = domainKeywords
	matcher.domainRegexMatcher = domainRegexMatcher
	matcher.ipCIDRMatcher = ipPrefixSet
	return nil
}

func (matcher *Matcher) MatchDomain(domain string) bool {
	domain = strings.ToLower(trimDomainRootDot(domain))
	if matcher.domainFullAndSuffixMatcher.match(domain) {
		return true
	}
	for _, keyword := range matcher.domainKeywords {
		if strings.Contains(domain, keyword) {
			return true
		}
	}
	for _, regex := range matcher.domainRegexMatcher {
		if regex.MatchString(domain) {
			return true
		}
	}
	return false
}

func (matcher *Matcher) MatchIP(ip netip.Addr) bool {
	return matcher.ipCIDRMatcher.Contains(ip.Unmap())
}

func (matcher *Matcher) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var matchRules []string
	err := json.UnmarshalDecode(dec, &matchRules)
	if err != nil {
		return errors.New("fail to parse 'match' rules", err)
	}

	*matcher = *newMatcher(matchRules)
	return nil
}

func unknownRuleTypeError(i int, rule string) error {
	return errors.Newf("'match.[%v]' (%q) has an unknown prefix; valid prefixes are: %v/",
		i+1, rule, strings.Join(allRuleTypes, "/, "))
}

func validateDomainRule(domain string) error {
	trimmed := trimDomainRootDot(domain)
	if !netutil.IsHostname(trimmed) {
		return errors.Newf("domain %q does not conform to RFC 1123", domain)
	}
	return nil
}

// compileDomainRegex compiles pattern into a case-insensitive regex, because
// domains are case-insensitive.
func compileDomainRegex(pattern string) (*regexp.Regexp, error) {
	regex, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		// If the pattern itself has an error, use that error. It does not show
		// the "(?i)" that the user did not write.
		_, patternErr := regexp.Compile(pattern)
		if patternErr != nil {
			err = patternErr
		}
		return nil, errors.WithStack(err)
	}
	return regex, nil
}

// bart.Fast does not support IPv4-in-IPv6 addresses, so unmap them.
func toPrefixUnmapped(ip netip.Addr, bits int) (netip.Prefix, error) {
	if ip.Is4In6() {
		return errors.WithStack2(ip.Unmap().Prefix(bits - 96))
	}
	return errors.WithStack2(ip.Prefix(bits))
}
