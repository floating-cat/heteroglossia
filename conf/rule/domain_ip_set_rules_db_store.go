package rule

import (
	"database/sql"
	"net/netip"
	"os"
	"slices"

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

// DomainIPSetRulesQueryStore opens the rules database on the first query, so
// the file does not have to exist if no rule uses the database.
type DomainIPSetRulesQueryStore struct {
	ruleDBFilePath string
	db             *sql.DB
}

func NewDomainIPSetRulesQueryStore(ruleDBFilePath string) *DomainIPSetRulesQueryStore {
	return &DomainIPSetRulesQueryStore{ruleDBFilePath: ruleDBFilePath}
}

func (store *DomainIPSetRulesQueryStore) Close() {
	if store.db != nil {
		_ = store.db.Close()
	}
}

func (store *DomainIPSetRulesQueryStore) query(query string, tag string) (*sql.Rows, error) {
	if store.db == nil {
		// sql.Open does not check if the file exists, so check it here.
		_, err := os.Stat(store.ruleDBFilePath)
		if err != nil {
			return nil, errors.WithStack(err)
		}

		db, err := sql.Open("sqlite", store.ruleDBFilePath)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		store.db = db
	}
	return errors.WithStack2(store.db.Query(query, tag))
}

func (store *DomainIPSetRulesQueryStore) queryDomainRulesByTag(tag string, consumer func(domainType domainType, domain string) error) error {
	rows, err := store.query(domainRulesSqlQueryTemplate, tag)
	if err != nil {
		return err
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

	// If a read of rows fails, the loop also ends early. Check for this error
	// first. If there is no error, there is no row.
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
	rows, err := store.query(ipSetRulesSqlQueryTemplate, tag)
	if err != nil {
		return err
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
		case 0, 1:
			err := consumeCIDRsBytes(cidrs, cidrTypeID == 0, tag, consumer)
			if err != nil {
				return err
			}
		default:
			return errors.Newf("invalid CIDR type %v when querying database", cidrTypeID)
		}
	}

	// If a read of rows fails, the loop also ends early. Check for this error
	// first. If there is no error, there is no row.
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

	// Each CIDR is an IP address followed by a byte for the prefix bits.
	for cidr := range slices.Chunk(cidrsBytes, cidrSize) {
		// The length check above makes each address 4 or 16 bytes long, so
		// AddrFromSlice cannot fail.
		ip, _ := netip.AddrFromSlice(cidr[:cidrSize-1])
		err := consume(ip, int(cidr[cidrSize-1]))
		if err != nil {
			return err
		}
	}
	return nil
}
