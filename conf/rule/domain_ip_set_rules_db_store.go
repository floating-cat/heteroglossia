package rule

import (
	"database/sql"
	"net/netip"
	"os"

	"github.com/floating-cat/heteroglossia/util/errors"
	_ "modernc.org/sqlite"
)

type domainType int

const (
	domainFull    = 0
	domainSuffix  = 1
	domainKeyword = 2
	domainRegex   = 3

	domainRulesSqlQueryTemplate = `
select type_id, value
from domains,
     json_each(domains.domains) domain
         join domain_tags ON domains.tag_id = domain_tags.id
where domain_tags.name = ?
`

	ipSetRulesSqlQueryTemplate = `
select type_id, cidrs
from ip_sets
         join ip_set_tags ON ip_sets.tag_id = ip_set_tags.id
where ip_set_tags.name = ?
`
)

type DomainIPSetRulesQueryStore struct {
	db *sql.DB
}

func NewDomainIPSetRulesQueryStore(ruleDBFilePath string) (*DomainIPSetRulesQueryStore, error) {
	// sql.Open doesn't check file existence, so we check it manually
	_, err := os.Stat(ruleDBFilePath)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	db, err := sql.Open("sqlite", ruleDBFilePath)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return &DomainIPSetRulesQueryStore{db}, nil
}

func (store *DomainIPSetRulesQueryStore) Close() {
	_ = store.db.Close()
}

func (store *DomainIPSetRulesQueryStore) queryDomainRulesByTag(tag string, consumer func(domainType domainType, domain string) error) error {
	rows, err := store.db.Query(domainRulesSqlQueryTemplate, tag)
	if err != nil {
		return errors.WithStack(err)
	}
	defer func() {
		_ = rows.Close()
	}()

	atLeastOneRow := false
	var domainTypeID int
	var domain string
	for rows.Next() {
		atLeastOneRow = true
		err := rows.Scan(&domainTypeID, &domain)
		if err != nil {
			return errors.WithStack(err)
		}

		switch domainTypeID {
		case domainFull, domainSuffix, domainKeyword, domainRegex:
			err := consumer(domainType(domainTypeID), domain)
			if err != nil {
				return err
			}
		default:
			return errors.Newf("invalid domain type %v when querying database", domainTypeID)
		}
	}

	// A failed read of rows also ends the loop early, so check for it before
	// concluding that there's no row.
	err = rows.Err()
	if err != nil {
		return errors.WithStack(err)
	}
	if !atLeastOneRow {
		return errors.Newf("no related domain tag found when querying database")
	}
	return nil
}

func (store *DomainIPSetRulesQueryStore) queryIPSetRulesByTag(tag string, consumer func(ip netip.Addr, bits int) error) error {
	rows, err := store.db.Query(ipSetRulesSqlQueryTemplate, tag)
	if err != nil {
		return errors.WithStack(err)
	}
	defer func() {
		_ = rows.Close()
	}()

	atLeastOneRow := false
	var cidrTypeID int
	var cidrs []byte
	for rows.Next() {
		err := rows.Scan(&cidrTypeID, &cidrs)
		if err != nil {
			return errors.WithStack(err)
		}
		atLeastOneRow = true

		switch cidrTypeID {
		case 0:
			err := consumeCIDRsBytes(cidrs, true, tag, consumer)
			if err != nil {
				return err
			}
		case 1:
			err := consumeCIDRsBytes(cidrs, false, tag, consumer)
			if err != nil {
				return err
			}
		default:
			return errors.Newf("invalid CIDR type %v when querying database", cidrTypeID)
		}
	}

	// A failed read of rows also ends the loop early, so check for it before
	// concluding that there's no row.
	err = rows.Err()
	if err != nil {
		return errors.WithStack(err)
	}
	if !atLeastOneRow {
		return errors.Newf("no related IP set found when querying database")
	}
	return nil
}

func consumeCIDRsBytes(cidrsBytes []byte, ipv4 bool, tag string, consume func(ip netip.Addr, bits int) error) error {
	var cidrSize int
	var ipNumber int
	if ipv4 {
		cidrSize = 5
		ipNumber = 4
	} else {
		cidrSize = 17
		ipNumber = 6
	}
	if len(cidrsBytes)%cidrSize != 0 {
		return errors.Newf("invalid IPv%v CIDR bytes size %v when querying IP set rules by tag %v",
			ipNumber, len(cidrsBytes), tag)
	}

	for i := 0; i < len(cidrsBytes); i += cidrSize {
		ip, ok := netip.AddrFromSlice(cidrsBytes[i : i+cidrSize-1])
		if !ok {
			return errors.Newf("invalid IP address size %v in the CIDR %v", cidrSize-1, cidrSize)
		}

		bits := int(cidrsBytes[i+cidrSize-1])
		err := consume(ip, bits)
		if err != nil {
			return err
		}
	}
	return nil
}
