
/**
 * [BoxLang]
 *
 * Copyright [2023] [Ortus Solutions, Corp]
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ortus.boxlang.modules.encrypt.bifs;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import ortus.boxlang.runtime.BoxRuntime;
import ortus.boxlang.runtime.context.IBoxContext;
import ortus.boxlang.runtime.context.ScriptingRequestBoxContext;
import ortus.boxlang.runtime.scopes.IScope;
import ortus.boxlang.runtime.scopes.Key;
import ortus.boxlang.runtime.scopes.VariablesScope;
import ortus.boxlang.runtime.types.exceptions.BoxRuntimeException;

public class BCryptTest {

	static BoxRuntime	instance;
	IBoxContext			context;
	IScope				variables;
	static Key			result	= new Key( "result" );

	@BeforeAll
	public static void setUp() {
		instance = BoxRuntime.getInstance( true );
	}

	@AfterAll
	public static void teardown() {
	}

	@BeforeEach
	public void setupEach() {
		context		= new ScriptingRequestBoxContext( instance.getRuntimeContext() );
		variables	= context.getScopeNearby( VariablesScope.name );
	}

	@DisplayName( "It tests the BCrypt Functionality" )
	@Test
	public void testBcrypt() {
		instance.executeSource(
		    """
		    pw="blah";
		    hash = BCryptHash( pw );
		    result = BCryptVerify( pw, hash );
		    """,
		    context );
		assertTrue( variables.getAsBoolean( result ) );

		instance.executeSource(
		    """
		    pw="blah";
		    hash = BCryptHash( pw, 5 );
		    result = BCryptVerify( pw, hash );
		    """,
		    context );
		assertTrue( variables.getAsBoolean( result ) );

	}

	@DisplayName( "It supports cost factors above 10" )
	@Test
	public void testBcryptHigherCost() {
		instance.executeSource(
		    """
		    pw="blah";
		    hash = BCryptHash( pw, 12 );
		    result = BCryptVerify( pw, hash ) && hash.startsWith( "$2a$12$" );
		    """,
		    context );
		assertTrue( variables.getAsBoolean( result ) );
	}

	@DisplayName( "It accepts the lowest cost factor" )
	@Test
	public void testBcryptLowestCost() {
		instance.executeSource(
		    """
		    pw="blah";
		    hash = BCryptHash( pw, 4 );
		    result = BCryptVerify( pw, hash );
		    """,
		    context );
		assertTrue( variables.getAsBoolean( result ) );
	}

	@DisplayName( "It rejects cost factors outside of 4 to 30" )
	@Test
	public void testBcryptCostOutOfRange() {
		assertThrows( BoxRuntimeException.class, () -> instance.executeSource( "BCryptHash( 'blah', 3 )", context ) );
		assertThrows( BoxRuntimeException.class, () -> instance.executeSource( "BCryptHash( 'blah', 31 )", context ) );
	}

	@DisplayName( "It verifies hashes made with another cost factor" )
	@Test
	public void testBcryptVerifyOtherCost() {
		instance.executeSource(
		    """
		    pw="blah";
		    result = BCryptVerify( pw, BCryptHash( pw, 6 ) ) && BCryptVerify( pw, BCryptHash( pw, 11 ) ) && !BCryptVerify( "nope", BCryptHash( pw, 6 ) );
		    """,
		    context );
		assertTrue( variables.getAsBoolean( result ) );
	}

}
